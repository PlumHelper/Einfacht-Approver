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

from . import crypto
from .store import NON_DELEGABLE_ACTIONS, ApproverStore, ForbiddenError, QuotaExceededError, can_access_repo

_PUBLIC_SUBMIT_FIELDS = frozenset({
    "id", "display_id", "repo", "action", "target_path",
    "prev_sha256", "target_sha256", "suite_seq", "status",
    "deny_reason", "created_at", "decided_at", "receipt", "original_id",
})
_MAX_CONCURRENT_REQUESTS = 128
_LEGACY_SUBMIT_CONTENT_TRUNCATION = 32000


def _render_login(error: str = "") -> str:
    err_html = f"<p style='color:#c00'>{html.escape(error)}</p>" if error else ""
    return (
        "<!doctype html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Einfacht Approver Login</title></head>"
        "<body style='font-family:sans-serif;max-width:480px;margin:40px auto;padding:0 16px'>"
        "<h2>Einfacht Isolated Approver v2</h2>"
        f"{err_html}"
        "<form method='post' action='/login'>"
        "<label>Approver Passphrase:<br>"
        "<input type='password' name='passphrase' style='width:100%;padding:8px;margin:8px 0'></label><br>"
        "<button type='submit' style='padding:10px 16px'>Sign in</button>"
        "</form></body></html>"
    )


def _parse_repos_field(raw_val: Any) -> list[str]:
    if isinstance(raw_val, list):
        return [str(x).strip() for x in raw_val if str(x).strip()]
    return [x.strip() for x in re.split(r"[\s,]+", str(raw_val or "")) if x.strip()]


def _render_keychains_section(store: ApproverStore, allowed_repos: frozenset[str],
                              banner: str = "") -> str:
    if "*" not in allowed_repos:
        return ""
    keychains = store.list_all_keychains()
    tokens = store.list_thread_tokens(allowed_repos)
    kc_rows = []
    for tid in sorted(set(keychains) | set(tokens)):
        repos = keychains.get(tid, [])
        tok = tokens.get(tid, "")
        chips = " ".join(
            f"<form method='post' action='/keychain/unbind' style='display:inline;margin-right:6px'>"
            f"<input type='hidden' name='approver' value='{html.escape(tid)}'>"
            f"<input type='hidden' name='repo' value='{html.escape(r)}'>"
            f"<code>{html.escape(r)}</code> <button type='submit' style='font-size:11px'>×</button></form>"
            for r in repos
        ) or "<span style='color:#888;font-size:12px'>(no repos bound)</span>"
        if tok:
            tok_html = (
                f"<div style='margin-top:4px;font-size:12px'>"
                f"Token: <code style='background:#f3f3f3;padding:2px 6px;border-radius:4px;user-select:all'>{html.escape(tok)}</code> "
                f"<button type='button' data-copy='{html.escape(tok)}' onclick='efCopy(this)' "
                f"style='font-size:11px;padding:2px 8px;cursor:pointer'>Copy Token</button> "
                f"<form method='post' action='/keychain' style='display:inline;margin-left:4px'>"
                f"<input type='hidden' name='approver' value='{html.escape(tid)}'>"
                f"<input type='hidden' name='issue_token' value='1'>"
                f"<button type='submit' style='font-size:11px;padding:2px 6px'>Rotate Token</button></form>"
                f"</div>"
            )
        else:
            tok_html = (
                f"<div style='margin-top:4px;font-size:12px;color:#777'>"
                f"Token: <span>(not stored / legacy hash)</span> "
                f"<form method='post' action='/keychain' style='display:inline;margin-left:4px'>"
                f"<input type='hidden' name='approver' value='{html.escape(tid)}'>"
                f"<input type='hidden' name='issue_token' value='1'>"
                f"<button type='submit' style='font-size:11px;padding:2px 6px'>Generate Token</button></form>"
                f"</div>"
            )
        kc_rows.append(
            f"<li style='margin-bottom:10px'><b><code>{html.escape(tid)}</code></b>: {chips}{tok_html}</li>"
        )
    banner_html = (
        f"<div style='background:#eef7ee;border:1px solid #4a8;padding:10px;border-radius:6px;margin:10px 0'>{banner}</div>"
        if banner else ""
    )
    return (
        "<h3>Thread Keychains (Bind Many Repos &amp; Issue Token — Admin Only)</h3>"
        f"{banner_html}"
        "<form method='post' action='/keychain' style='border:1px solid #ccc;padding:12px;border-radius:8px;margin-bottom:12px'>"
        "<div style='margin-bottom:8px'><label>Thread ID:<br>"
        "<input name='approver' placeholder='T3CODE_THREAD_ID' style='width:100%;padding:6px'></label></div>"
        "<div style='margin-bottom:8px'><label>Repos (comma / space / newline separated):<br>"
        "<textarea name='repos' rows='3' placeholder='ArchivalEra/Einfacht, org/repo-01, org/repo-02' style='width:100%;padding:6px'></textarea></label></div>"
        "<label><input type='checkbox' name='issue_token' value='1' checked> Issue / rotate thread token (saved for admin copy anytime)</label><br><br>"
        "<button type='submit' style='padding:8px 14px'>Bind Repos &amp; Issue Token</button>"
        "</form>"
        f"<ul>{''.join(kc_rows) or '<li>No thread keychains bound yet.</li>'}</ul>"
    )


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


def _request_content_badge(r: dict[str, Any]) -> tuple[bool, str, str]:
    tc = str(r.get("target_content") or "")
    tsha = str(r.get("target_sha256") or "")
    action = str(r.get("action") or "")
    tpath = str(r.get("target_path") or "")
    if tc and crypto.norm_content_sha256(tc) == tsha:
        return True, "CONTENT VERIFIED (sha256 matches target_sha256)", "#1b6e2d"
    if tpath == "zreflect/SEAL.json" and tc and _seal_tree_matches(tc, tsha):
        return True, "SEAL TREE DIGEST PRESENT (verify target_content before signing)", "#1b6e2d"
    if action in ("key.rotate", "suite.switch", "principles.disable") or tsha in ("DELETED", "off", "on", "NONE"):
        return False, "SYMBOLIC / DIGEST TARGET (no raw file hash binding)", "#8a5300"
    return False, "UNVERIFIED SUMMARY (target_content missing, truncated, or hash mismatch — inspect hashes carefully)", "#b00"


def _render_dashboard(store: ApproverStore, allowed_repos: frozenset[str], approver: str,
                      banner: str = "") -> str:
    pending = store.list_requests(allowed_repos, status="pending", limit=200)
    delegs, revoked = store.list_delegations(allowed_repos)
    rev_set = set(revoked)
    cards = []
    for r in pending:
        suite_line = f" · seq: <code>{r['suite_seq']}</code>" if r.get("suite_seq") is not None else ""
        deleg_btn = (
            "" if r["action"] in NON_DELEGABLE_ACTIONS
            else f"<button name='mode' value='delegate_30m' style='padding:8px 12px'>Delegate 30m ({html.escape(r['action'])})</button>"
        )
        verified, badge_txt, badge_color = _request_content_badge(r)
        tc = str(r.get("target_content") or "")
        tc_status = "" if verified else " — UNVERIFIED"
        tc_block = (
            f"<details style='margin:6px 0'><summary style='cursor:pointer;font-size:12px'>"
            f"Target content ({len(tc)} chars{tc_status})</summary>"
            f"<pre style='background:#f9f9f9;border:1px solid #ddd;padding:8px;max-height:260px;overflow:auto'>"
            f"{html.escape(tc)}</pre></details>"
            if tc else "<div style='font-size:12px;color:#888'>(no target_content supplied)</div>"
        )
        sum_label = "Diff summary:" if verified else "Agent-reported summary (UNVERIFIED):"
        cards.append(
            f"<div style='border:1px solid #999;border-radius:8px;padding:12px;margin:12px 0'>"
            f"<div><b>{html.escape(r.get('display_id', r['id']))}</b> · Action: <code>{html.escape(r['action'])}</code>{suite_line}</div>"
            f"<div>Repo: <code>{html.escape(r['repo'])}</code> · Agent: <code>{html.escape(r['agent_id'])}</code></div>"
            f"<div>File: <code>{html.escape(r['target_path'])}</code></div>"
            f"<div style='font-size:12px;font-weight:bold;color:{badge_color};margin:4px 0'>{html.escape(badge_txt)}</div>"
            f"<div style='font-size:12px;color:#555;word-break:break-all'>"
            f"prev: <code>{html.escape(r['prev_sha256'])}</code><br>"
            f"target: <code>{html.escape(r['target_sha256'])}</code></div>"
            f"{tc_block}"
            f"<div style='font-size:12px;color:#555;margin-top:4px'>{sum_label}</div>"
            f"<pre style='background:#f6f6f6;padding:8px;overflow:auto'>{html.escape(r['diff_summary'])}</pre>"
            f"<form method='post' action='/approve' style='display:flex;gap:8px;flex-wrap:wrap'>"
            f"<input type='hidden' name='req_id' value='{html.escape(r['id'])}'>"
            f"<button name='mode' value='single' style='padding:8px 12px'>Approve Once</button>"
            f"{deleg_btn}"
            f"<input type='text' name='deny_reason' placeholder='Deny reason' style='padding:6px;flex:1;min-width:180px'>"
            f"<button name='mode' value='deny' style='padding:8px 12px;color:#b00'>Deny</button>"
            f"</form></div>"
        )
    deleg_rows = [
        f"<li><code>{html.escape(d['id'])}</code> · {html.escape(d['repo'])} · {html.escape(d['action'])}"
        + (" <b>[REVOKED]</b>" if d["id"] in rev_set else
           f" <form method='post' action='/revoke' style='display:inline'>"
           f"<input type='hidden' name='id' value='{html.escape(d['id'])}'>"
           f"<button type='submit'>Revoke</button></form>")
        + "</li>"
        for d in delegs
    ]
    return (
        "<!doctype html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Einfacht Approver v2</title></head>"
        "<body style='font-family:sans-serif;max-width:760px;margin:24px auto;padding:0 16px'>"
        "<div style='display:flex;justify-content:space-between;align-items:center'>"
        f"<h2>Einfacht Approver v2</h2>"
        "<form method='post' action='/logout'><button type='submit'>Sign out</button></form></div>"
        f"<p style='color:#555'>Approver: <b>{html.escape(approver)}</b> · Repos: <code>{html.escape(', '.join(sorted(allowed_repos)))}</code></p>"
        f"<h3>Pending Requests ({len(cards)})</h3>"
        f"{''.join(cards) or '<p>No pending requests.</p>'}"
        f"<h3>Active Delegations ({len(deleg_rows)})</h3>"
        f"<ul>{''.join(deleg_rows) or '<li>None</li>'}</ul>"
        f"{_render_keychains_section(store, allowed_repos, banner)}"
        "<script>"
        "if('scrollRestoration' in history){history.scrollRestoration='manual';}"
        "function efCopy(btn){"
        "var t=btn.getAttribute('data-copy')||'';"
        "var done=function(){var o=btn.textContent;btn.textContent='Copied!';setTimeout(function(){btn.textContent=o;},1200);};"
        "if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(t).then(done).catch(function(){efFallbackCopy(t,done);});}"
        "else{efFallbackCopy(t,done);}"
        "}"
        "function efFallbackCopy(t,done){"
        "var ta=document.createElement('textarea');ta.value=t;ta.style.position='fixed';ta.style.opacity='0';"
        "document.body.appendChild(ta);ta.select();try{document.execCommand('copy');}catch(e){}document.body.removeChild(ta);done();"
        "}"
        "document.addEventListener('submit',function(e){"
        "var f=e.target;if(!f||f.tagName!=='FORM')return;"
        "var act=f.getAttribute('action')||'';"
        "if(act==='/logout'||act==='/login')return;"
        "e.preventDefault();"
        "var x=window.scrollX,y=window.scrollY;"
        "var fd=new FormData(f);"
        "if(e.submitter&&e.submitter.name){fd.set(e.submitter.name,e.submitter.value||'');}"
        "var body=new URLSearchParams();fd.forEach(function(v,k){body.append(k,v);});"
        "fetch(act,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:body.toString(),credentials:'same-origin'})"
        ".then(function(r){return r.text();})"
        ".then(function(h){"
        "var doc=new DOMParser().parseFromString(h,'text/html');"
        "if(doc&&doc.body){document.body.innerHTML=doc.body.innerHTML;history.replaceState(null,'','/');window.scrollTo(x,y);}"
        "});"
        "});"
        "</script>"
        "</body></html>"
    )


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
            self._html(200, _render_dashboard(self.store, ident[1], ident[0]) if ident else _render_login())
        elif path == "/pubkey":
            self._json(200, self.store.pubkey_payload())
        elif path == "/revocations":
            self._json(200, {"revoked": self.store.list_revocations()})
        elif path == "/receipts":
            repo_name = (qs.get("repo", [""])[0] or "").strip()
            if not repo_name:
                self._json(400, {"error": "missing_repo"})
                return
            self._json(200, {"repo": repo_name, "receipts": self.store.list_approved_receipts(repo_name)})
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
            self._html(429, _render_login("Too many failed login attempts. Try again later."))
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
                self._html(401, _render_login("Invalid passphrase"))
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
            self._html(200, _render_dashboard(self.store, ident[1], ident[0], banner=msg))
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
