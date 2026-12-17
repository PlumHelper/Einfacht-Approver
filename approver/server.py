"""ThreadingHTTPServer implementing Approver Protocol v2 and RBAC-scoped Web UI."""
from __future__ import annotations

import contextlib
import hashlib
import html
import http.cookies
import http.server
import json
import re
import ssl
import threading
import urllib.parse
from typing import Any

from . import crypto, ui
from .store import ApproverStore, ForbiddenError, QuotaExceededError, can_access_repo

_PUBLIC_SUBMIT_FIELDS = frozenset({
    "id", "display_id", "repo", "action", "target_path",
    "prev_sha256", "target_sha256", "suite_seq", "status",
    "deny_reason", "created_at", "decided_at", "receipt", "original_id",
})
_MAX_CONCURRENT_REQUESTS = 128
_LEGACY_SUBMIT_CONTENT_TRUNCATION = 32000


def _parse_repos_field(raw_val: Any) -> list[str]:
    if isinstance(raw_val, list):
        return [str(x).strip() for x in raw_val if str(x).strip()]
    return [x.strip() for x in re.split(r"[\s,]+", str(raw_val or "")) if x.strip()]


def _seal_tree_matches(tc: str, target_sha: str) -> bool:
    try:
        data = json.loads(tc)
    except ValueError:
        return False
    if not isinstance(data, dict):
        return False
    files = data.get("files")
    if not isinstance(files, dict):
        return False
    computed = hashlib.sha256(crypto.canonical_bytes(files)).hexdigest()
    return str(data.get("tree_sha256") or "") == target_sha and computed == target_sha


class _ApproverHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 10.0
    store: ApproverStore
    is_tls: bool = False

    def handle(self) -> None:
        try:
            super().handle()
        except (TimeoutError, BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    def log_message(self, format: str, *args: Any) -> None:
        return

    def finish(self) -> None:
        try:
            super().finish()
        finally:
            self.store.close_thread_conn()

    def _json(self, code: int, obj: Any) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _html(self, code: int, body_str: str, cookie: str | None = None) -> None:
        body = body_str.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location: str, cookie: str | None = None) -> None:
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()

    def _session_id(self) -> str | None:
        raw = self.headers.get("Cookie", "")
        c = http.cookies.SimpleCookie()
        try:
            c.load(raw)
        except http.cookies.CookieError:
            return None
        return c["approver_sess"].value if "approver_sess" in c else None

    def _client_ip(self) -> str:
        return str(self.client_address[0]) if self.client_address else "unknown"

    def _current_identity(self) -> tuple[str, frozenset[str]] | None:
        self._rate_limited = False
        ip = self._client_ip()
        auth = self.headers.get("Authorization") or ""
        if auth.startswith("Bearer "):
            if not self.store.auth_rate_allowed(ip):
                self._rate_limited = True
                return None
            ident = self.store.bearer_identity(auth[7:].strip())
            if ident:
                return ident
            self.store.record_auth_failure(ip)
            return None
        pw = (self.headers.get("X-Approver-Pass") or "").strip()
        if pw:
            if not self.store.auth_rate_allowed(ip):
                self._rate_limited = True
                return None
            ident = self.store.verify_approver(pw) or self.store.bearer_identity(pw)
            if ident:
                return ident
            self.store.record_auth_failure(ip)
            return None
        return self.store.session_identity(self._session_id())

    def _require_auth(self, *, wildcard_only: bool = False) -> tuple[str, frozenset[str]] | None:
        ident = self._current_identity()
        if getattr(self, "_rate_limited", False):
            self._json(429, {"error": "too_many_requests"})
            return None
        if not ident or (wildcard_only and "*" not in ident[1]):
            self._json(403, {"error": "forbidden"})
            return None
        return ident

    def _get_request_item(self, key: str) -> None:
        ident = self._require_auth()
        if not ident:
            return
        req = self.store.get_request(key)
        if not req:
            self._json(404, {"error": "not_found"})
            return
        if not can_access_repo(ident[1], req["repo"]):
            self._json(403, {"error": "forbidden"})
            return
        self._json(200, req)

    def _get_api_list(self, path: str, qs: dict[str, list[str]]) -> None:
        ident = self._require_auth()
        if not ident:
            return
        if path == "/api/delegations":
            delegs, rev = self.store.list_delegations(ident[1])
            self._json(200, {"approver": ident[0], "allowed_repos": sorted(ident[1]), "delegations": delegs, "revoked": rev})
            return
        status = qs.get("status", ["pending" if path == "/api/pending" else ""])[0] or None
        items = self.store.list_requests(ident[1], status=status)
        self._json(200, {"approver": ident[0], "allowed_repos": sorted(ident[1]), "requests": items, "pending": items})

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path, qs = parsed.path, urllib.parse.parse_qs(parsed.query)
        if path == "/":
            ident = self._current_identity()
            page = (
                ui.render_dashboard(self.store, ident[1], ident[0], seal_match_fn=_seal_tree_matches)
                if ident else ui.render_login()
            )
            self._html(200, page)
        elif path == "/pubkey":
            self._json(200, self.store.pubkey_payload())
        elif path == "/revocations":
            self._json(200, {"revoked": self.store.list_revocations()})
        elif path == "/receipts":
            repo_name = (qs.get("repo", [""])[0] or "").strip()
            if not repo_name:
                self._json(400, {"error": "missing_repo"})
                return
            self._json(200, {
                "repo": repo_name,
                "receipts": self.store.list_approved_receipts(repo_name),
                "pending_count": self.store.count_pending(repo_name),
            })
        elif path.startswith("/requests/"):
            self._get_request_item(urllib.parse.unquote(path.split("/", 2)[2]))
        elif path in ("/api/requests", "/api/pending", "/api/delegations"):
            self._get_api_list(path, qs)
        else:
            self._json(404, {"error": "not_found"})

    def _read_body(self) -> str | None:
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            self._json(411, {"error": "chunked_unsupported"})
            return None
        raw_len = self.headers.get("Content-Length", "0") or "0"
        try:
            n = int(raw_len)
        except ValueError:
            self._json(400, {"error": "bad_content_length"})
            return None
        if n < 0:
            self._json(400, {"error": "bad_content_length"})
            return None
        if n > 1_048_576:
            self._json(413, {"error": "payload_too_large"})
            return None
        if n == 0:
            return ""
        try:
            buf = self.rfile.read(n)
        except (TimeoutError, OSError):
            with contextlib.suppress(OSError):
                self._json(408, {"error": "request_timeout"})
            self.close_connection = True
            return None
        if len(buf) < n:
            with contextlib.suppress(OSError):
                self._json(400, {"error": "incomplete_body"})
            self.close_connection = True
            return None
        return buf.decode("utf-8", errors="replace")

    def _parse_json_or_form(self, raw: str) -> dict[str, Any]:
        ctype = self.headers.get("Content-Type", "")
        if "application/json" in ctype:
            try:
                data = json.loads(raw or "{}")
                return data if isinstance(data, dict) else {}
            except ValueError:
                return {}
        parsed = urllib.parse.parse_qs(raw)
        return {k: v[0] for k, v in parsed.items() if v}

    @staticmethod
    def _validate_question_item(tc: str, tsha: str) -> tuple[str, str] | None:
        if tsha != "DELETED" and (not tc or crypto.norm_content_sha256(tc) != tsha):
            return ("content_hash_mismatch", "question target_content sha256 does not match target_sha256")
        norm_tc = tc.replace("\r\n", "\n").replace("\r", "\n")
        for m in re.finditer(r"^\*\*Settling:\*\*\s*(.+)$", norm_tc, re.MULTILINE):
            cmd = m.group(1).split(" -- ")[0].strip()
            stripped = re.sub(r"'[^']*'|\"(?:\\.|[^\"\\])*\"", " ", cmd).replace("||", " ")
            if "|" in stripped:
                prefix = stripped[:stripped.index("|")]
                has_pipefail = bool(re.search(r"(?:^|[;&])\s*set\s+(?:-\w+\s+)*-o\s+pipefail\b", prefix))
                resets = bool(re.search(r"(?:^|[;&\s])set\s+\+o\s+pipefail\b", stripped))
                if not has_pipefail or resets:
                    return ("bare_pipe_unprotected", "Settling cmd uses unprotected pipeline; enable `set -o pipefail` before `|`")
        return None

    def _validate_submit_item(self, body: Any) -> tuple[str, str] | None:
        if not isinstance(body, dict) or not all(str(body.get(k) or "").strip() for k in ("repo", "action", "target_path", "target_sha256")):
            return ("missing_fields", "")
        action = str(body.get("action") or "").strip()
        tpath = str(body.get("target_path") or "").strip()
        tsha = str(body.get("target_sha256") or "").strip()
        raw_tc = body.get("target_content")
        tc = raw_tc if isinstance(raw_tc, str) else ""
        if action in ("question.create", "question.modify"):
            return self._validate_question_item(tc, tsha)
        if tc and len(tc) != _LEGACY_SUBMIT_CONTENT_TRUNCATION:
            exempt = action in ("key.rotate", "suite.switch", "principles.disable") or tsha in ("DELETED", "off", "on", "NONE")
            seal_tree = tpath == "zreflect/SEAL.json" and _seal_tree_matches(tc, tsha)
            if not exempt and not seal_tree and crypto.norm_content_sha256(tc) != tsha:
                return ("content_hash_mismatch", "target_content sha256 does not match target_sha256")
        return None

    def _submit_response_view(self, req: dict[str, Any]) -> dict[str, Any]:
        # Only expose stored target_content/diff_summary/agent metadata when caller is authorized for this repo.
        has_auth_hdr = bool(self.headers.get("Authorization") or (self.headers.get("X-Approver-Pass") or "").strip())
        ident = self._current_identity() if (has_auth_hdr or self._session_id()) else None
        if ident and can_access_repo(ident[1], req["repo"]):
            return req
        return {k: v for k, v in req.items() if k in _PUBLIC_SUBMIT_FIELDS}

    def _post_submit(self, raw: str) -> None:
        if not self.store.submit_rate_allowed(self._client_ip()):
            self._json(429, {"error": "too_many_requests"})
            return
        try:
            body = json.loads(raw or "{}")
        except ValueError:
            self._json(400, {"error": "bad_json"})
            return
        err = self._validate_submit_item(body)
        if err:
            code, detail = err
            self._json(400, {"error": code, **({"detail": detail} if detail else {})})
            return
        try:
            req, is_new, _was_inserted = self.store.submit_request_checked(body)
        except QuotaExceededError as exc:
            self._json(429, {"error": "quota_exceeded", "detail": str(exc)})
            return
        except ValueError as exc:
            self._json(400, {"error": "bad_request", "detail": str(exc)})
            return
        self._json(201 if is_new else 200, self._submit_response_view(req))

    def _post_login(self, raw: str) -> None:
        ip = self._client_ip()
        if not self.store.auth_rate_allowed(ip):
            self._html(429, ui.render_login("Too many failed login attempts. Try again later."))
            return
        data = self._parse_json_or_form(raw)
        secret_val = str(data.get("passphrase") or "").strip()
        pw_hit = self.store.authenticate_passphrase(secret_val)
        if pw_hit:
            tok = self.store.create_session(pw_hit[0], auth_kind="passphrase", cred_hash=pw_hit[2])
        else:
            tok_hit = self.store.authenticate_bearer(secret_val)
            if not tok_hit:
                self.store.record_auth_failure(ip)
                self._html(401, ui.render_login("Invalid passphrase"))
                return
            tok = self.store.create_session(tok_hit[0], auth_kind="token", cred_hash=tok_hit[2])
        sec = "; Secure" if self.is_tls else ""
        self._redirect("/", cookie=f"approver_sess={tok}; HttpOnly; SameSite=Lax; Path=/{sec}")

    def _post_logout(self) -> None:
        sess_tok = self._session_id()
        if sess_tok:
            self.store.delete_session(sess_tok)
        sec = "; Secure" if self.is_tls else ""
        self._redirect("/", cookie=f"approver_sess=; Max-Age=0; Path=/{sec}")

    def _post_keychain_unbind(self, path: str, data: dict[str, Any], ap_name: str,
                              allowed_repos: frozenset[str]) -> None:
        repo_name = str(data.get("repo") or "").strip()
        if not ap_name or not repo_name:
            self._json(400, {"error": "missing_fields"})
            return
        self.store.unbind_keychain(ap_name, repo_name, allowed_repos=allowed_repos)
        if path == "/keychain/unbind":
            self._redirect("/")
        else:
            self._json(200, {"approver": ap_name, "repo": repo_name, "unbound": True})

    def _post_keychain(self, path: str, raw: str) -> None:
        ident = self._require_auth(wildcard_only=True)
        if not ident:
            return
        data = self._parse_json_or_form(raw)
        ap_name = str(data.get("approver") or "").strip()
        if path in ("/api/keychain/unbind", "/keychain/unbind"):
            self._post_keychain_unbind(path, data, ap_name, ident[1])
            return
        repos_list = _parse_repos_field(data.get("repos") if data.get("repos") is not None else data.get("repo"))
        if not ap_name or (not repos_list and not data.get("issue_token")):
            self._json(400, {"error": "missing_fields"})
            return
        bound = self.store.bind_keychain_many(ap_name, repos_list, allowed_repos=ident[1])
        issued_tok = self.store.issue_thread_token(ap_name, allowed_repos=ident[1]) if data.get("issue_token") else None
        if path == "/keychain":
            msg = f"Bound <code>{html.escape(ap_name)}</code> → <code>{html.escape(', '.join(bound or ['(unchanged)']))}</code>"
            if issued_tok:
                msg += f"<br>Token (copy into <code>request_secret</code>): <code>{html.escape(issued_tok)}</code>"
            self._html(200, ui.render_dashboard(
                self.store, ident[1], ident[0], banner=msg, seal_match_fn=_seal_tree_matches,
            ))
            return
        out: dict[str, Any] = {"approver": ap_name, "repos": bound, "bound": True}
        if issued_tok:
            out["token"] = issued_tok
        self._json(200, out)

    def _apply_decide_or_withdraw(self, path: str, data: dict[str, Any],
                                  ident: tuple[str, frozenset[str]]) -> None:
        if path == "/api/decide-batch":
            decisions = data.get("decisions")
            if not isinstance(decisions, list):
                self._json(400, {"error": "bad_request", "detail": "decisions must be a list"})
                return
            self._json(200, {"results": self.store.decide_batch(decisions, approver=ident[0], allowed_repos=ident[1])})
            return
        req_id = str(data.get("req_id") or "").strip()
        if not req_id:
            self._json(400, {"error": "missing_req_id"})
            return
        if path == "/api/withdraw":
            updated = self.store.withdraw_request(req_id, actor=ident[0], allowed_repos=ident[1],
                                                  reason=str(data.get("reason") or ""))
        else:
            raw_mode = data.get("mode")
            mode = "single" if raw_mode is None else str(raw_mode)
            updated = self.store.decide_request(
                req_id, mode, approver=ident[0], allowed_repos=ident[1],
                deny_reason=str(data.get("deny_reason") or ""))
        if updated is None:
            self._json(404, {"error": "not_found"})
            return
        self._redirect("/") if path == "/approve" else self._json(200, updated)

    def _post_decide_or_withdraw(self, path: str, raw: str) -> None:
        ident = self._require_auth()
        if not ident:
            return
        data = self._parse_json_or_form(raw)
        try:
            self._apply_decide_or_withdraw(path, data, ident)
        except ValueError as exc:
            err_code = "bad_mode" if path in ("/api/decide", "/approve") else "bad_request"
            self._json(400, {"error": err_code, "detail": str(exc)})
        except ForbiddenError as exc:
            self._json(403, {"error": "forbidden", "detail": str(exc)})
        except KeyError:
            self._json(404, {"error": "not_found"})

    def _post_revoke(self, path: str, raw: str) -> None:
        ident = self._require_auth()
        if not ident:
            return
        target_id = str(self._parse_json_or_form(raw).get("id") or "").strip()
        if not target_id:
            self._json(400, {"error": "missing_id"})
            return
        try:
            self.store.revoke_id(target_id, allowed_repos=ident[1])
        except ForbiddenError as exc:
            self._json(403, {"error": "forbidden", "detail": str(exc)})
            return
        self._redirect("/") if path == "/revoke" else self._json(200, {"revoked": target_id})

    def _csrf_ok(self, path: str) -> bool:
        if path == "/login" or self.headers.get("Authorization") or (self.headers.get("X-Approver-Pass") or "").strip():
            return True
        if not self._session_id():
            return True
        sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sfs in ("cross-site", "same-site"):
            return False
        origin = (self.headers.get("Origin") or "").strip()
        host = (self.headers.get("Host") or "").strip().lower()
        return not origin or (bool(host) and urllib.parse.urlparse(origin).netloc.lower() == host)

    def do_POST(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if not self._csrf_ok(path):
            self._json(403, {"error": "csrf_rejected"})
            return
        raw = self._read_body()
        if raw is None:
            return
        direct = {
            "/logout": lambda _r: self._post_logout(),
            "/requests": self._post_submit,
            "/login": self._post_login,
        }
        if path in direct:
            direct[path](raw)
        elif path in ("/api/keychain/bind", "/keychain", "/api/keychain/unbind", "/keychain/unbind"):
            self._post_keychain(path, raw)
        elif path in ("/api/decide", "/approve", "/api/decide-batch", "/api/withdraw"):
            self._post_decide_or_withdraw(path, raw)
        elif path in ("/api/revoke", "/revoke"):
            self._post_revoke(path, raw)
        else:
            self._json(404, {"error": "not_found"})


def make_handler(store: ApproverStore, *, is_tls: bool = False) -> type[http.server.BaseHTTPRequestHandler]:
    class _BoundHandler(_ApproverHandler):
        pass

    _BoundHandler.store = store
    _BoundHandler.is_tls = is_tls
    return _BoundHandler


class _BoundedThreadingHTTPServer(http.server.ThreadingHTTPServer):
    """Bounded-concurrency ThreadingHTTPServer enforcing socket read timeouts."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int],
                 request_handler_class: type[http.server.BaseHTTPRequestHandler]) -> None:
        self._conn_sem = threading.BoundedSemaphore(_MAX_CONCURRENT_REQUESTS)
        super().__init__(server_address, request_handler_class)

    def _prepare_connection(self, request: Any) -> Any | None:
        try:
            request.settimeout(10.0)
            return request
        except OSError:
            return None

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_sem.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_sem.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        conn: Any = None
        try:
            conn = self._prepare_connection(request)
            if conn is None:
                self.shutdown_request(request)
                return
            super().process_request_thread(conn, client_address)
        finally:
            self._conn_sem.release()


class _TLSThreadingHTTPServer(_BoundedThreadingHTTPServer):
    """Bounded ThreadingHTTPServer that performs TLS handshakes inside worker threads."""

    def __init__(self, server_address: tuple[str, int],
                 request_handler_class: type[http.server.BaseHTTPRequestHandler],
                 ssl_context: ssl.SSLContext) -> None:
        self.ssl_context = ssl_context
        super().__init__(server_address, request_handler_class)

    def _prepare_connection(self, request: Any) -> Any | None:
        try:
            request.settimeout(10.0)
            tls_sock = self.ssl_context.wrap_socket(request, server_side=True)
            tls_sock.settimeout(10.0)
            return tls_sock
        except (ssl.SSLError, OSError):
            return None


def create_server(host: str, port: int, store: ApproverStore,
                  ssl_context: ssl.SSLContext | None = None) -> http.server.ThreadingHTTPServer:
    """Create a bounded `ThreadingHTTPServer` bound to `(host, port)` (HTTPS when `ssl_context` is given)."""
    handler = make_handler(store, is_tls=ssl_context is not None)
    if ssl_context is not None:
        return _TLSThreadingHTTPServer((host, port), handler, ssl_context)
    return _BoundedThreadingHTTPServer((host, port), handler)
