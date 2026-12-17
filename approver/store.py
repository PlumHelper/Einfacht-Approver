"""SQLite WAL-backed store with composite indexes and RBAC."""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import secrets
import sqlite3
import tempfile
import threading
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import crypto

NON_DELEGABLE_ACTIONS = frozenset({"key.rotate", "suite.switch"})
MAX_PENDING_PER_REPO = 100
MAX_PENDING_TOTAL = 2000
PENDING_TTL_SEC = 7 * 86400
MAX_HISTORY_ROWS = 5000
_AUTH_WINDOW_SEC = 60
_AUTH_MAX_FAILURES = 5
_AUTH_LOCKOUT_SEC = 60
_AUTH_TRACKED_IPS_MAX = 4096
_SUBMIT_WINDOW_SEC = 60
_SUBMIT_MAX_PER_IP = 240

_SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA busy_timeout=5000;

CREATE TABLE IF NOT EXISTS requests (
    id TEXT PRIMARY KEY,
    display_id TEXT NOT NULL,
    repo TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target_path TEXT NOT NULL,
    prev_sha256 TEXT NOT NULL,
    target_sha256 TEXT NOT NULL,
    diff_summary TEXT NOT NULL,
    target_content TEXT NOT NULL,
    suite_seq INTEGER,
    status TEXT NOT NULL,
    deny_reason TEXT NOT NULL DEFAULT '',
    decided_by TEXT NOT NULL DEFAULT '',
    receipt_json TEXT,
    created_at INTEGER NOT NULL,
    decided_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_req_dedup
    ON requests(repo, action, target_path, prev_sha256, target_sha256, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_req_repo_status
    ON requests(repo, status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_req_display
    ON requests(display_id);

CREATE TABLE IF NOT EXISTS delegations (
    id TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    action TEXT NOT NULL,
    approver TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_deleg_lookup
    ON delegations(repo, action, expires_at DESC);

CREATE TABLE IF NOT EXISTS revocations (
    id TEXT PRIMARY KEY,
    revoked_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    approver TEXT NOT NULL,
    repos_json TEXT NOT NULL,
    auth_kind TEXT NOT NULL DEFAULT 'passphrase',
    cred_hash TEXT NOT NULL DEFAULT '',
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS repo_counters (
    repo TEXT PRIMARY KEY,
    last_seq INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS approver_keychains (
    approver TEXT NOT NULL,
    repo TEXT NOT NULL,
    bound_at INTEGER NOT NULL,
    PRIMARY KEY (approver, repo)
);

CREATE TABLE IF NOT EXISTS thread_tokens (
    token_hash TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL,
    token_plain TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);
"""


def can_access_repo(allowed_repos: frozenset[str], repo: str) -> bool:
    """True iff `allowed_repos` grants access to `repo` (`*` or exact match)."""
    return "*" in allowed_repos or repo in allowed_repos


class ForbiddenError(Exception):
    """Raised when an approver lacks RBAC permission for the target repo/action."""


class QuotaExceededError(Exception):
    """Raised when pending request queue or storage quotas are exceeded."""


class ApproverStore:
    """Thread-safe SQLite WAL store for multi-repo Ed25519 approvals."""

    def __init__(self, state_dir: Path, pass_file: Path):
        self.state_dir = Path(state_dir)
        self.pass_file = Path(pass_file)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        crypto.restrict_private_path(self.state_dir, is_dir=True)
        self.db_path = self.state_dir / "approver.db"
        self.priv: Any
        self.pub_pem_str: str
        self.key_id: str
        self.priv, self.pub_pem_str, self.key_id = crypto.load_or_create_keypair(self.state_dir)
        self.pq_pub_pem_str: str | None = getattr(self.priv, "pq_pub_pem", None)
        self._local = threading.local()
        self._conns: list[sqlite3.Connection] = []
        self._write_lock = threading.RLock()
        self._auth_cache_sig: tuple[int, int] | None = None
        self._auth_cache: dict[str, tuple[str, frozenset[str], str] | None] = {}
        self._entries_cache: dict[str, tuple[frozenset[str], str, str, bool]] = {}
        self._auth_rate_lock = threading.Lock()
        self._auth_failures: dict[str, list[float]] = {}
        self._auth_locked_until: dict[str, float] = {}
        self._submit_times: dict[str, list[float]] = {}
        self._harden_pass_paths()
        self._init_db()

    def _harden_pass_paths(self) -> None:
        if crypto.is_windows_os():
            parent = self.pass_file.parent
            try:
                tmp_root = Path(tempfile.gettempdir()).resolve()
                parent_res = parent.resolve()
                is_shared_root = len(parent_res.parts) <= 2 or parent_res == tmp_root
            except OSError:
                is_shared_root = True
            if not is_shared_root and not parent.exists() and crypto.is_windows_admin():
                parent.mkdir(parents=True, exist_ok=True)
            if parent.is_dir() and not is_shared_root:
                crypto.restrict_private_path(parent, is_dir=True)
        if self.pass_file.is_file():
            crypto.restrict_private_path(self.pass_file, is_dir=False)

    @staticmethod
    def _prune_ip_bucket(buckets: dict[str, list[float]], client_ip: str, cutoff: float) -> None:
        if len(buckets) >= _AUTH_TRACKED_IPS_MAX and client_ip not in buckets:
            for ip in [k for k, ts in buckets.items() if not ts or ts[-1] <= cutoff]:
                buckets.pop(ip, None)
            if len(buckets) >= _AUTH_TRACKED_IPS_MAX:
                buckets.pop(next(iter(buckets)), None)

    def auth_rate_allowed(self, client_ip: str, *, now: float | None = None) -> bool:
        """True iff `client_ip` is not currently locked out after repeated auth failures."""
        t = time.monotonic() if now is None else now
        with self._auth_rate_lock:
            until = self._auth_locked_until.get(client_ip, 0.0)
            if until > t:
                return False
            self._auth_locked_until.pop(client_ip, None)
            return True

    def record_auth_failure(self, client_ip: str, *, now: float | None = None) -> bool:
        """Record one failed auth attempt for `client_ip`. Returns `True` if lockout triggered."""
        t = time.monotonic() if now is None else now
        cutoff = t - _AUTH_WINDOW_SEC
        with self._auth_rate_lock:
            self._prune_ip_bucket(self._auth_failures, client_ip, cutoff)
            for stale_ip in [k for k, u in self._auth_locked_until.items() if u <= t]:
                self._auth_locked_until.pop(stale_ip, None)
            recent = [x for x in self._auth_failures.get(client_ip, ()) if x > cutoff]
            recent.append(t)
            self._auth_failures[client_ip] = recent
            if len(recent) >= _AUTH_MAX_FAILURES:
                self._auth_locked_until[client_ip] = t + _AUTH_LOCKOUT_SEC
                return True
            return False

    def submit_rate_allowed(self, client_ip: str, *, now: float | None = None) -> bool:
        """Enforce sliding-window `POST /requests` rate limit per `client_ip`."""
        t = time.monotonic() if now is None else now
        cutoff = t - _SUBMIT_WINDOW_SEC
        with self._auth_rate_lock:
            self._prune_ip_bucket(self._submit_times, client_ip, cutoff)
            recent = [x for x in self._submit_times.get(client_ip, ()) if x > cutoff]
            if len(recent) >= _SUBMIT_MAX_PER_IP:
                self._submit_times[client_ip] = recent
                return False
            recent.append(t)
            self._submit_times[client_ip] = recent
            return True

    def _conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(str(self.db_path), timeout=10.0, isolation_level=None, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA busy_timeout=5000")
            self._local.conn = conn
            with self._write_lock:
                self._conns.append(conn)
        return conn

    @contextlib.contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        """Serialize SQLite write transactions with guarded rollback."""
        with self._write_lock:
            c = self._conn()
            c.execute("BEGIN IMMEDIATE")
            try:
                yield c
                c.execute("COMMIT")
            except Exception:
                if c.in_transaction:
                    c.execute("ROLLBACK")
                raise

    def close(self) -> None:
        """Close all tracked SQLite connections."""
        with self._write_lock:
            for conn in self._conns:
                with contextlib.suppress(sqlite3.Error):
                    conn.close()
            self._conns.clear()
            self._local.conn = None

    def _init_db(self) -> None:
        with self._write_lock:
            c = self._conn()
            c.executescript(_SCHEMA_SQL)
            with contextlib.suppress(sqlite3.OperationalError):
                c.execute("ALTER TABLE thread_tokens ADD COLUMN token_plain TEXT NOT NULL DEFAULT ''")
            with contextlib.suppress(sqlite3.OperationalError):
                c.execute("ALTER TABLE sessions ADD COLUMN auth_kind TEXT NOT NULL DEFAULT 'passphrase'")
            with contextlib.suppress(sqlite3.OperationalError):
                c.execute("ALTER TABLE sessions ADD COLUMN cred_hash TEXT NOT NULL DEFAULT ''")
            for db_part in (self.db_path, Path(f"{self.db_path}-wal"), Path(f"{self.db_path}-shm")):
                if db_part.is_file():
                    crypto.restrict_private_path(db_part, is_dir=False)

    def close_thread_conn(self) -> None:
        """Close thread-local SQLite connection if open."""
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            with self._write_lock:
                with contextlib.suppress(sqlite3.Error):
                    conn.close()
                if conn in self._conns:
                    self._conns.remove(conn)
            self._local.conn = None

    def key_info(self) -> tuple[str, str]:
        return self.pub_pem_str, self.key_id

    def pubkey_payload(self) -> dict[str, str]:
        out = {"public_key_pem": self.pub_pem_str, "key_id": self.key_id}
        if self.pq_pub_pem_str:
            out["pq_public_key_pem"] = self.pq_pub_pem_str
        return out

    def bind_keychain_many(self, approver: str, repos: list[str] | tuple[str, ...],
                           *, allowed_repos: frozenset[str] | None = None) -> list[str]:
        """Bind multiple `repos` to `approver`'s keychain in one transaction."""
        if allowed_repos is not None and "*" not in allowed_repos:
            raise ForbiddenError("only wildcard owner can modify keychains")
        cleaned = sorted({r.strip() for r in repos if r and r.strip()})
        if not cleaned:
            return []
        now = int(time.time())
        with self._tx() as c:
            for repo in cleaned:
                c.execute(
                    "INSERT OR IGNORE INTO approver_keychains(approver, repo, bound_at) VALUES(?,?,?)",
                    (approver, repo, now),
                )
        return cleaned

    def unbind_keychain(self, approver: str, repo: str,
                        *, allowed_repos: frozenset[str] | None = None) -> None:
        """Remove `repo` from `approver`'s keychain."""
        if allowed_repos is not None and "*" not in allowed_repos:
            raise ForbiddenError("only wildcard owner can modify keychains")
        with self._write_lock:
            self._conn().execute(
                "DELETE FROM approver_keychains WHERE approver=? AND repo=?",
                (approver, repo),
            )

    def list_all_keychains(self) -> dict[str, list[str]]:
        """Return `{approver: [repo, ...]}` across all keychains."""
        rows = self._conn().execute(
            "SELECT approver, repo FROM approver_keychains ORDER BY approver, repo"
        ).fetchall()
        out: dict[str, list[str]] = {}
        for r in rows:
            out.setdefault(str(r["approver"]), []).append(str(r["repo"]))
        return out

    def issue_thread_token(self, thread_id: str,
                           *, allowed_repos: frozenset[str] | None = None) -> str:
        """Issue a bearer token bound directly to `thread_id` (invalidates prior tokens and token sessions)."""
        if allowed_repos is not None and "*" not in allowed_repos:
            raise ForbiddenError("only wildcard owner can issue thread tokens")
        tok = "ef-tok-" + secrets.token_urlsafe(24)
        tok_hash = hashlib.sha256(tok.encode("utf-8")).hexdigest()
        with self._tx() as c:
            c.execute("DELETE FROM thread_tokens WHERE thread_id=?", (thread_id,))
            c.execute("DELETE FROM sessions WHERE approver=? AND auth_kind='token'", (thread_id,))
            c.execute(
                "INSERT INTO thread_tokens(token_hash, thread_id, token_plain, created_at) VALUES(?,?,?,?)",
                (tok_hash, thread_id, tok, int(time.time())),
            )
        return tok

    def list_thread_tokens(self, allowed_repos: frozenset[str]) -> dict[str, str]:
        """Return `{thread_id: token_plain}` strictly for wildcard admin (`*` in `allowed_repos`)."""
        if "*" not in allowed_repos:
            raise ForbiddenError("only wildcard admin can view thread tokens")
        rows = self._conn().execute(
            "SELECT thread_id, token_plain FROM thread_tokens ORDER BY thread_id"
        ).fetchall()
        return {str(r["thread_id"]): str(r["token_plain"] or "") for r in rows}

    def authenticate_bearer(self, token: str | None) -> tuple[str, frozenset[str], str] | None:
        """Resolve a `thread_tokens` bearer token to `(thread_id, keychain_repos, tok_hash)`."""
        clean = (token or "").strip()
        if not clean:
            return None
        tok_hash = hashlib.sha256(clean.encode("utf-8")).hexdigest()
        row = self._conn().execute(
            "SELECT thread_id FROM thread_tokens WHERE token_hash=?",
            (tok_hash,),
        ).fetchone()
        if row is not None:
            tid = str(row["thread_id"])
            return tid, self._effective_repos(tid, frozenset()), tok_hash
        return None

    def bearer_identity(self, token: str | None) -> tuple[str, frozenset[str]] | None:
        """Resolve a `thread_tokens` bearer token (or active session token) to `(approver, repos)`."""
        hit = self.authenticate_bearer(token)
        if hit is not None:
            return hit[0], hit[1]
        return self.session_identity((token or "").strip() or None)

    def _effective_repos(self, approver: str, static_repos: frozenset[str]) -> frozenset[str]:
        if "*" in static_repos:
            return static_repos
        rows = self._conn().execute(
            "SELECT repo FROM approver_keychains WHERE approver=?",
            (approver,),
        ).fetchall()
        kc = {str(r["repo"]) for r in rows}
        return static_repos | frozenset(kc)

    def _clear_pass_cache(self) -> None:
        with self._write_lock:
            self._auth_cache_sig = None
            self._auth_cache.clear()
            self._entries_cache.clear()

    def _current_pass_entries(self) -> dict[str, tuple[frozenset[str], str, str, bool]]:
        if not self.pass_file.is_file():
            self._clear_pass_cache()
            return {}
        try:
            st = self.pass_file.stat()
            sig = (st.st_mtime_ns, st.st_size)
            with self._write_lock:
                if self._auth_cache_sig == sig and self._entries_cache:
                    return dict(self._entries_cache)
            self._harden_pass_paths()
            raw = self.pass_file.read_text("utf-8")
            st_after = self.pass_file.stat()
            sig_after = (st_after.st_mtime_ns, st_after.st_size)
        except OSError:
            return {}
        entries = crypto.parse_pass_entries(raw)
        if sig_after == sig:
            with self._write_lock:
                self._auth_cache.clear()
                self._auth_cache_sig = sig
                self._entries_cache = dict(entries)
        return dict(entries)

    def _refresh_cache_for_sig(self, sig: tuple[int, int]) -> bool:
        with self._write_lock:
            if self._auth_cache_sig != sig:
                self._auth_cache.clear()
                self._entries_cache.clear()
                self._auth_cache_sig = sig
                return True
        return False

    def authenticate_passphrase(self, passphrase: str) -> tuple[str, frozenset[str], str] | None:
        """Verify `passphrase` against `admin.pass`; return `(approver, effective_repos, cred_hash)`."""
        if not self.pass_file.is_file():
            self._clear_pass_cache()
            return None
        try:
            st = self.pass_file.stat()
            sig = (st.st_mtime_ns, st.st_size)
            pw_key = hashlib.sha256(passphrase.encode("utf-8")).hexdigest()
            need_harden = self._refresh_cache_for_sig(sig)
            with self._write_lock:
                if pw_key in self._auth_cache:
                    cached = self._auth_cache[pw_key]
                    return (cached[0], self._effective_repos(cached[0], cached[1]), cached[2]) if cached else None
            if need_harden:
                self._harden_pass_paths()
            raw = self.pass_file.read_text("utf-8")
            st_after = self.pass_file.stat()
            sig_after = (st_after.st_mtime_ns, st_after.st_size)
        except OSError:
            return None
        ident = crypto.verify_passphrase_digest(raw, passphrase)
        entries = crypto.parse_pass_entries(raw)
        if sig_after == sig:
            with self._write_lock:
                if self._auth_cache_sig == sig:
                    self._auth_cache[pw_key] = ident
                    self._entries_cache = dict(entries)
        if ident is None:
            return None
        return ident[0], self._effective_repos(ident[0], ident[1]), ident[2]

    def verify_approver(self, passphrase: str) -> tuple[str, frozenset[str]] | None:
        hit = self.authenticate_passphrase(passphrase)
        return (hit[0], hit[1]) if hit is not None else None

    def create_session(self, approver: str, repos: frozenset[str] = frozenset(), ttl_sec: int = 86400,
                       *, auth_kind: str = "passphrase", cred_hash: str = "") -> str:
        tok = secrets.token_urlsafe(32)
        exp = int(time.time()) + ttl_sec
        with self._tx() as c:
            c.execute("DELETE FROM sessions WHERE expires_at <= ?", (int(time.time()),))
            c.execute(
                "INSERT INTO sessions(token, approver, repos_json, auth_kind, cred_hash, expires_at) VALUES(?,?,?,?,?,?)",
                (tok, approver, "[]", auth_kind, cred_hash, exp),
            )
        return tok

    def _live_token_session(self, ap: str, cred_hash: str) -> tuple[str, frozenset[str]] | None:
        tok_row = self._conn().execute(
            "SELECT 1 FROM thread_tokens WHERE thread_id=? AND token_hash=?",
            (ap, cred_hash),
        ).fetchone()
        return (ap, self._effective_repos(ap, frozenset())) if tok_row is not None else None

    def _live_passphrase_session(self, ap: str, cred_hash: str) -> tuple[str, frozenset[str]] | None:
        entry = self._current_pass_entries().get(ap)
        if entry is None:
            return None
        live_digest = crypto.pass_entry_digest(ap, entry[1], entry[2], entry[3])
        if not hmac.compare_digest(live_digest, cred_hash):
            return None
        return ap, self._effective_repos(ap, entry[0])

    def session_identity(self, token: str | None) -> tuple[str, frozenset[str]] | None:
        """Resolve a browser session token against LIVE pass/token/keychain state (never static snapshots)."""
        if not token:
            return None
        row = self._conn().execute(
            "SELECT approver, auth_kind, cred_hash, expires_at FROM sessions WHERE token = ?",
            (token,),
        ).fetchone()
        if row is None or int(row["expires_at"]) <= int(time.time()):
            return None
        ap, auth_kind, cred_hash = str(row["approver"]), str(row["auth_kind"] or ""), str(row["cred_hash"] or "")
        if not cred_hash:
            return None
        if auth_kind == "token":
            return self._live_token_session(ap, cred_hash)
        if auth_kind == "passphrase":
            return self._live_passphrase_session(ap, cred_hash)
        return None

    def delete_session(self, token: str) -> None:
        with self._write_lock:
            self._conn().execute("DELETE FROM sessions WHERE token = ?", (token,))

    def _row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        raw_rec = d.pop("receipt_json", None)
        if raw_rec:
            d["receipt"] = json.loads(raw_rec)
        return d

    def _sign_req_receipt(self, req: dict[str, Any], *, decided_by: str,
                          delegation_id: str | None = None, ttl_sec: int = 3600) -> dict[str, Any]:
        now = int(time.time())
        exp = now + ttl_sec
        payload: dict[str, Any] = {
            "id": f"rec-{uuid.uuid4().hex[:12]}",
            "req_id": req["id"],
            "repo": req["repo"],
            "action": req["action"],
            "target": req["target_path"],
            "target_path": req["target_path"],
            "prev_sha256": req["prev_sha256"],
            "target_sha256": req["target_sha256"],
            "decided_by": decided_by,
            "issued_at": now,
            "expires_at": exp,
        }
        if req.get("suite_seq") is not None:
            payload["suite_seq"] = int(req["suite_seq"])
        if delegation_id:
            payload["delegation_id"] = delegation_id
        return crypto.sign_receipt(self.priv, payload)

    @staticmethod
    def _parse_suite_seq(raw_seq: Any) -> int | None:
        if raw_seq is None:
            return None
        if isinstance(raw_seq, (bool, float)):
            raise ValueError("invalid suite_seq")
        return int(raw_seq)

    def _active_delegation(self, c: sqlite3.Connection, repo: str, action: str, now: int) -> sqlite3.Row | None:
        if action in NON_DELEGABLE_ACTIONS:
            return None
        return c.execute(
            """SELECT d.* FROM delegations d
               WHERE d.repo=? AND d.action=? AND d.expires_at > ?
                 AND d.id NOT IN (SELECT id FROM revocations)
               ORDER BY d.expires_at DESC LIMIT 1""",
            (repo, action, now),
        ).fetchone()

    @staticmethod
    def _normalize_request_fields(body: dict[str, Any], *, expected_repo: str | None = None) -> dict[str, Any]:
        if not isinstance(body, dict):
            raise ValueError("request item must be an object")
        repo = str(body.get("repo") or expected_repo or "").strip()
        if expected_repo is not None and repo != expected_repo:
            raise ValueError(f"item repo {repo!r} != {expected_repo!r}")
        action = str(body.get("action") or "").strip()
        target_path = str(body.get("target_path") or "").strip()
        target_sha = str(body.get("target_sha256") or "")
        if not (repo and action and target_path and target_sha.strip()):
            raise ValueError("missing required request fields")
        return {
            "repo": repo,
            "action": action,
            "target_path": target_path,
            "prev": str(body.get("prev_sha256") or "NONE"),
            "target": target_sha,
            "agent_id": str(body.get("agent_id") or "agent"),
            "diff_summary": str(body.get("diff_summary") or "")[:16000],
            "target_content": str(body.get("target_content") or "")[:262144],
            "suite_seq": ApproverStore._parse_suite_seq(body.get("suite_seq")),
        }

    def _enforce_queue_bounds_in_tx(self, c: sqlite3.Connection, repo: str, now: int) -> None:
        c.execute(
            """UPDATE requests
               SET status='expired', deny_reason='expired unreviewed request', decided_by='system:ttl', decided_at=?
               WHERE status='pending' AND created_at <= ?""",
            (now, now - PENDING_TTL_SEC),
        )
        c.execute(
            """DELETE FROM requests WHERE id IN (
                   SELECT id FROM requests
                   WHERE status IN ('denied', 'withdrawn', 'superseded', 'expired')
                      OR (status IN ('approved', 'approved_delegated') AND created_at <= ?)
                   ORDER BY created_at DESC, rowid DESC
                   LIMIT -1 OFFSET ?
               )""",
            (now - 86400, MAX_HISTORY_ROWS),
        )
        repo_cnt = int(c.execute("SELECT COUNT(*) FROM requests WHERE repo=? AND status='pending'", (repo,)).fetchone()[0])
        if repo_cnt >= MAX_PENDING_PER_REPO:
            raise QuotaExceededError(f"pending quota exceeded for {repo} (limit={MAX_PENDING_PER_REPO})")
        tot_cnt = int(c.execute("SELECT COUNT(*) FROM requests WHERE status='pending'").fetchone()[0])
        if tot_cnt >= MAX_PENDING_TOTAL:
            raise QuotaExceededError(f"global pending quota exceeded (limit={MAX_PENDING_TOTAL})")

    def _submit_one_in_tx(self, c: sqlite3.Connection, fields: dict[str, Any],
                           now: int) -> tuple[dict[str, Any], bool, bool]:
        """Insert or reuse one request in an active tx. Returns `(row_dict, is_new_pending, was_inserted)`."""
        suite_seq = fields["suite_seq"]
        key_fields = {
            "repo": fields["repo"], "action": fields["action"], "target_path": fields["target_path"],
            "prev": fields["prev"], "target": fields["target"],
        }
        reused = self._reuse_existing_in_tx(c, key_fields, suite_seq, now)
        if reused is not None:
            return reused[0], reused[1], False
        self._enforce_queue_bounds_in_tx(c, fields["repo"], now)

        cnt_row = c.execute("SELECT last_seq FROM repo_counters WHERE repo=?", (fields["repo"],)).fetchone()
        next_num = (int(cnt_row["last_seq"]) if cnt_row else 0) + 1
        c.execute("INSERT OR REPLACE INTO repo_counters(repo, last_seq) VALUES(?,?)", (fields["repo"], next_num))
        req_id, display_id = f"req-{uuid.uuid4().hex[:12]}", f"{fields['repo']}#{next_num}"

        status, decided_by, decided_at, receipt = "pending", "", None, None
        deleg = self._active_delegation(c, fields["repo"], fields["action"], now)
        if deleg is not None:
            status, decided_by, decided_at = "approved_delegated", str(deleg["approver"]), now
            receipt = self._sign_req_receipt(
                {"id": req_id, "repo": fields["repo"], "action": fields["action"],
                 "target_path": fields["target_path"], "prev_sha256": fields["prev"],
                 "target_sha256": fields["target"], "suite_seq": suite_seq},
                decided_by=decided_by, delegation_id=str(deleg["id"]),
            )

        c.execute(
            """INSERT INTO requests(
                   id, display_id, repo, agent_id, action, target_path,
                   prev_sha256, target_sha256, diff_summary, target_content,
                   suite_seq, status, deny_reason, decided_by, receipt_json,
                   created_at, decided_at
               ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (req_id, display_id, fields["repo"], fields["agent_id"], fields["action"], fields["target_path"],
             fields["prev"], fields["target"], fields["diff_summary"], fields["target_content"],
             suite_seq, status, "", decided_by,
             json.dumps(receipt) if receipt else None, now, decided_at),
        )
        row = c.execute("SELECT * FROM requests WHERE id=?", (req_id,)).fetchone()
        return self._row_to_dict(row), (status == "pending"), True

    def submit_request(self, body: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        """Insert or deduplicate an immutable pending request. Returns `(request_dict, is_new_pending)`."""
        req, is_new, _was_inserted = self.submit_request_checked(body)
        return req, is_new

    def submit_request_checked(self, body: dict[str, Any]) -> tuple[dict[str, Any], bool, bool]:
        """Insert or deduplicate an immutable request. Returns `(request_dict, is_new_pending, was_inserted)`."""
        fields = self._normalize_request_fields(body)
        now = int(time.time())
        with self._tx() as c:
            return self._submit_one_in_tx(c, fields, now)

    @staticmethod
    def _receipt_body(rec: dict[str, Any]) -> dict[str, Any]:
        return rec["payload"] if isinstance(rec.get("payload"), dict) else rec

    def _is_receipt_live(self, rec: dict[str, Any], revoked: set[str], now: int,
                         *, include_expired: bool = False) -> bool:
        body = self._receipt_body(rec)
        if str(body.get("id") or "") in revoked or str(body.get("delegation_id") or "") in revoked:
            return False
        if include_expired:
            return True
        exp_ts = self._parse_exp_ts(body.get("expires_at"))
        return exp_ts is not None and exp_ts > now

    def _reuse_existing_in_tx(self, c: sqlite3.Connection, body: dict[str, str],
                              suite_seq: int | None, now: int) -> tuple[dict[str, Any], bool] | None:
        existing = c.execute(
            """SELECT * FROM requests
               WHERE repo=? AND action=? AND target_path=? AND prev_sha256=? AND target_sha256=?
                 AND COALESCE(suite_seq, -1) = COALESCE(?, -1)
               ORDER BY created_at DESC, rowid DESC LIMIT 1""",
            (body["repo"], body["action"], body["target_path"], body["prev"], body["target"], suite_seq),
        ).fetchone()
        if existing is None:
            return None
        ex = self._row_to_dict(existing)
        if ex["status"] == "denied":
            return {**ex, "status": "rejected_duplicate", "original_id": ex["id"]}, False
        if ex["status"] == "pending":
            return ex, False
        if ex["status"] in ("approved", "approved_delegated"):
            ex_rec = ex.get("receipt") or {}
            ex_body = self._receipt_body(ex_rec)
            ids = (str(ex_body.get("id") or ""), str(ex_body.get("delegation_id") or ""))
            rev = {str(r["id"]) for r in c.execute("SELECT id FROM revocations WHERE id IN (?,?)", ids).fetchall()}
            if self._is_receipt_live(ex_rec, rev, now):
                return ex, False
        return None

    def get_request(self, key: str) -> dict[str, Any] | None:
        c = self._conn()
        row = c.execute("SELECT * FROM requests WHERE id=?", (key,)).fetchone()
        if row is None:
            row = c.execute(
                "SELECT * FROM requests WHERE display_id=? ORDER BY created_at DESC LIMIT 1",
                (key,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    @staticmethod
    def _fair_round_robin_rows(rows: list[sqlite3.Row], limit: int) -> list[sqlite3.Row]:
        if len(rows) <= limit:
            return rows
        by_repo: dict[str, list[sqlite3.Row]] = {}
        for r in rows:
            by_repo.setdefault(str(r["repo"]), []).append(r)
        picked: list[sqlite3.Row] = []
        idx = 0
        while len(picked) < limit:
            added = False
            for rlist in by_repo.values():
                if idx < len(rlist):
                    picked.append(rlist[idx])
                    added = True
                    if len(picked) >= limit:
                        break
            if not added:
                break
            idx += 1
        return picked

    def list_requests(self, allowed_repos: frozenset[str], status: str | None = None,
                      limit: int = 200) -> list[dict[str, Any]]:
        if not allowed_repos:
            return []
        clauses: list[str] = []
        params: list[Any] = []
        if "*" not in allowed_repos:
            placeholders = ",".join("?" for _ in allowed_repos)
            clauses.append(f"repo IN ({placeholders})")
            params.extend(sorted(allowed_repos))
        if status:
            clauses.append("status=?")
            params.append(status)
        where = f"WHERE {' AND '.join(clauses)} " if clauses else ""
        fetch_lim = MAX_PENDING_TOTAL if status == "pending" else limit
        params.append(fetch_lim)
        rows = self._conn().execute(
            f"SELECT * FROM requests {where}ORDER BY created_at DESC, rowid DESC LIMIT ?",  # noqa: S608 - `where` is built from fixed fragments, values are bound
            params,
        ).fetchall()
        chosen = self._fair_round_robin_rows(rows, limit) if status == "pending" else rows[:limit]
        return [self._row_to_dict(r) for r in chosen]

    @staticmethod
    def _check_decide_auth(req: dict[str, Any], mode: str, approver: str,
                           allowed_repos: frozenset[str]) -> None:
        if not can_access_repo(allowed_repos, req["repo"]):
            raise ForbiddenError(f"approver {approver!r} cannot access {req['repo']!r}")
        if req["action"] in NON_DELEGABLE_ACTIONS and mode == "delegate_30m":
            raise ForbiddenError(f"{req['action']} cannot create delegations")

    def _approve_one_in_tx(self, c: sqlite3.Connection, req: dict[str, Any], mode: str,
                           *, approver: str, now: int) -> None:
        deleg_id = None
        if mode == "delegate_30m":
            deleg_id = f"del-{uuid.uuid4().hex[:10]}"
            c.execute(
                "INSERT INTO delegations(id, repo, action, approver, expires_at, created_at) VALUES(?,?,?,?,?,?)",
                (deleg_id, req["repo"], req["action"], approver, now + 1800, now),
            )
        receipt = self._sign_req_receipt(req, decided_by=approver, delegation_id=deleg_id)
        c.execute(
            "UPDATE requests SET status='approved', decided_by=?, receipt_json=?, decided_at=? WHERE id=?",
            (approver, json.dumps(receipt), now, req["id"]),
        )

    def _decide_one_in_tx(self, c: sqlite3.Connection, req_id: str, mode: str, *, approver: str,
                          allowed_repos: frozenset[str], deny_reason: str, now: int) -> dict[str, Any] | None:
        if mode not in ("single", "delegate_30m", "deny"):
            raise ValueError(f"invalid decide mode: {mode!r}")
        row = c.execute("SELECT * FROM requests WHERE id=?", (req_id,)).fetchone()
        if row is None:
            return None
        req = self._row_to_dict(row)
        self._check_decide_auth(req, mode, approver, allowed_repos)
        if req["status"] != "pending":
            return req

        if mode == "deny":
            c.execute(
                "UPDATE requests SET status='denied', deny_reason=?, decided_by=?, decided_at=? WHERE id=?",
                (deny_reason.strip() or "denied by approver", approver, now, req_id),
            )
        else:
            self._approve_one_in_tx(c, req, mode, approver=approver, now=now)
        updated = c.execute("SELECT * FROM requests WHERE id=?", (req_id,)).fetchone()
        return self._row_to_dict(updated)

    def decide_request(self, req_id: str, mode: str, *, approver: str,
                       allowed_repos: frozenset[str], deny_reason: str = "") -> dict[str, Any] | None:
        now = int(time.time())
        with self._tx() as c:
            return self._decide_one_in_tx(
                c, req_id, mode, approver=approver,
                allowed_repos=allowed_repos, deny_reason=deny_reason, now=now,
            )

    def decide_batch(self, decisions: list[dict[str, Any]], *, approver: str,
                     allowed_repos: frozenset[str]) -> list[dict[str, Any]]:
        if not isinstance(decisions, list) or not decisions:
            raise ValueError("decisions must be a non-empty list")
        now = int(time.time())
        with self._tx() as c:
            out: list[dict[str, Any]] = []
            for item in decisions:
                if not isinstance(item, dict) or not str(item.get("req_id") or "").strip():
                    raise ValueError("each decision requires non-empty req_id")
                req_id = str(item["req_id"]).strip()
                raw_mode = item.get("mode")
                mode = "single" if raw_mode is None else str(raw_mode)
                reason = str(item.get("deny_reason") or "")
                res = self._decide_one_in_tx(
                    c, req_id, mode, approver=approver,
                    allowed_repos=allowed_repos, deny_reason=reason, now=now,
                )
                if res is None:
                    raise KeyError(req_id)
                out.append(res)
            return out

    def withdraw_request(self, req_id: str, *, actor: str, allowed_repos: frozenset[str],
                         reason: str = "") -> dict[str, Any] | None:
        now = int(time.time())
        with self._tx() as c:
            row = c.execute("SELECT * FROM requests WHERE id=?", (req_id,)).fetchone()
            if row is None:
                return None
            req = self._row_to_dict(row)
            if not can_access_repo(allowed_repos, req["repo"]):
                raise ForbiddenError(f"actor {actor!r} cannot withdraw {req['repo']!r}")
            if req["status"] != "pending":
                return req
            c.execute(
                "UPDATE requests SET status='withdrawn', deny_reason=?, decided_by=?, decided_at=? WHERE id=?",
                (reason.strip() or "withdrawn by submitter", actor, now, req_id),
            )
            updated = c.execute("SELECT * FROM requests WHERE id=?", (req_id,)).fetchone()
            return self._row_to_dict(updated)

    def list_delegations(self, allowed_repos: frozenset[str]) -> tuple[list[dict[str, Any]], list[str]]:
        c = self._conn()
        now = int(time.time())
        rev = self.list_revocations()
        if not allowed_repos:
            return [], rev
        if "*" in allowed_repos:
            rows = c.execute("SELECT * FROM delegations WHERE expires_at > ? ORDER BY created_at DESC", (now,)).fetchall()
        else:
            placeholders = ",".join("?" for _ in allowed_repos)
            rows = c.execute(
                f"SELECT * FROM delegations WHERE repo IN ({placeholders}) AND expires_at > ? ORDER BY created_at DESC",  # noqa: S608 - placeholders only
                [*sorted(allowed_repos), now],
            ).fetchall()
        return [dict(r) for r in rows], rev

    def revoke_id(self, target_id: str, *, allowed_repos: frozenset[str]) -> bool:
        now = int(time.time())
        with self._tx() as c:
            row = c.execute("SELECT repo FROM delegations WHERE id=?", (target_id,)).fetchone()
            if row is not None and not can_access_repo(allowed_repos, str(row["repo"])):
                raise ForbiddenError("cannot revoke delegation for another repo")
            if row is None and "*" not in allowed_repos:
                raise ForbiddenError("only wildcard owner can revoke arbitrary id")
            c.execute("INSERT OR IGNORE INTO revocations(id, revoked_at) VALUES(?,?)", (target_id, now))
        return True

    def list_revocations(self) -> list[str]:
        rows = self._conn().execute("SELECT id FROM revocations ORDER BY id").fetchall()
        return [str(r["id"]) for r in rows]

    @staticmethod
    def _parse_exp_ts(raw_exp: Any) -> float | None:
        if isinstance(raw_exp, (int, float)):
            return float(raw_exp)
        if isinstance(raw_exp, str) and raw_exp.strip():
            txt = raw_exp.strip()
            try:
                return float(txt)
            except ValueError:
                try:
                    norm = txt[:-1] + "+00:00" if txt.endswith("Z") else txt
                    dt = datetime.fromisoformat(norm)
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=UTC)
                    return dt.timestamp()
                except ValueError:
                    return None
        return None

    def _parse_live_receipt(self, raw_json: str, revoked: set[str], now: int,
                            *, include_expired: bool) -> dict[str, Any] | None:
        try:
            rec = json.loads(raw_json)
        except ValueError:
            return None
        if not isinstance(rec, dict):
            return None
        return rec if self._is_receipt_live(rec, revoked, now, include_expired=include_expired) else None

    def count_pending(self, repo: str) -> int:
        """Return the number of non-expired pending requests for `repo`."""
        cutoff = int(time.time()) - PENDING_TTL_SEC
        row = self._conn().execute(
            "SELECT COUNT(*) AS cnt FROM requests WHERE repo=? AND status='pending' AND created_at > ?",
            (repo, cutoff),
        ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    def list_approved_receipts(self, repo: str, *, include_expired: bool = False,
                               limit: int = 200) -> list[dict[str, Any]]:
        """Read-only fetch of active non-revoked receipts for `repo` (newest per transition)."""
        now = int(time.time())
        c = self._conn()
        revoked = {str(r["id"]) for r in c.execute("SELECT id FROM revocations").fetchall()}
        rows = c.execute(
            """SELECT action, target_path, prev_sha256, target_sha256, suite_seq, receipt_json
               FROM requests
               WHERE repo=? AND status IN ('approved', 'approved_delegated') AND receipt_json IS NOT NULL
               ORDER BY COALESCE(decided_at, created_at) DESC, created_at DESC, rowid DESC""",
            (repo,),
        ).fetchall()
        out: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str, str, Any]] = set()
        for r in rows:
            key = (
                str(r["action"]), str(r["target_path"]),
                str(r["prev_sha256"]), str(r["target_sha256"]), r["suite_seq"],
            )
            if key in seen:
                continue
            rec = self._parse_live_receipt(str(r["receipt_json"]), revoked, now, include_expired=include_expired)
            if rec is None:
                continue
            seen.add(key)
            out.append(rec)
            if len(out) >= limit:
                break
        return out
