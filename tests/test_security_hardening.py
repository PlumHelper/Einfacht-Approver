"""Security regression tests covering all 12 Code Scanning hardening fixes (#1-#12)."""
from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from approver import crypto, ui
from approver.server import _BoundedThreadingHTTPServer, _seal_tree_matches, _TLSThreadingHTTPServer, create_server
from approver.store import MAX_PENDING_PER_REPO, ApproverStore


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _http_raw(url: str, *, method: str = "GET", body: bytes | None = None,
              headers: dict[str, str] | None = None,
              opener: urllib.request.OpenerDirector | None = None) -> tuple[int, str, dict[str, str]]:
    req = urllib.request.Request(url, data=body, headers=dict(headers or {}), method=method)
    op = opener or urllib.request.build_opener()
    try:
        with op.open(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8"), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8"), dict(exc.headers)


class SecurityHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        self.pass_file = self.root / "config" / "admin.pass"
        self.pass_file.parent.mkdir(parents=True)
        self.owner_pw = "owner-super-secret"
        self.scoped_pw = "scoped-secret"
        self.pass_file.write_text(
            f"owner:*:{crypto.hash_passphrase(self.owner_pw)}\n"
            f"reviewer:org/r1:{crypto.hash_passphrase(self.scoped_pw)}\n",
            encoding="utf-8",
        )
        os.chmod(self.pass_file, 0o644)
        self.store = ApproverStore(self.root / "state", self.pass_file)
        self.srv = create_server("127.0.0.1", 0, self.store)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.store.close()
        self._td.cleanup()

    def test_01_post_requests_redacts_stored_fields_without_repo_auth(self) -> None:
        secret_doc = '{"api_key_exemptions": ["internal"]}\n'
        sha = crypto.norm_content_sha256(secret_doc)
        payload = {
            "repo": "org/r1",
            "agent_id": "sensitive-agent",
            "action": "seal.core",
            "target_path": "secrets.json",
            "prev_sha256": "p0",
            "target_sha256": sha,
            "target_content": secret_doc,
            "diff_summary": "+sensitive diff line",
        }
        code1, txt1, _ = _http_raw(
            self.url + "/requests",
            method="POST",
            body=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(code1, 201)
        d1 = json.loads(txt1)
        self.assertNotIn("target_content", d1)
        self.assertNotIn("diff_summary", d1)
        self.assertNotIn("agent_id", d1)

        # Resubmitting metadata without target_content/diff_summary cannot harvest stored data
        probe = {
            "repo": "org/r1",
            "action": "seal.core",
            "target_path": "secrets.json",
            "prev_sha256": "p0",
            "target_sha256": sha,
        }
        code2, txt2, _ = _http_raw(
            self.url + "/requests",
            method="POST",
            body=json.dumps(probe).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(code2, 200)
        d2 = json.loads(txt2)
        self.assertEqual(d2["id"], d1["id"])
        self.assertNotIn("target_content", d2)
        self.assertNotIn("diff_summary", d2)
        self.assertNotIn("agent_id", d2)

        # Authenticated scoped/owner request still sees full details on GET /requests/{id}
        code3, txt3, _ = _http_raw(
            self.url + f"/requests/{d1['id']}",
            headers={"X-Approver-Pass": self.scoped_pw},
        )
        self.assertEqual(code3, 200)
        self.assertEqual(json.loads(txt3)["target_content"], secret_doc)

    def test_02_random_salt_and_startup_pass_file_hardening(self) -> None:
        h1 = crypto.hash_passphrase("same-pass")
        h2 = crypto.hash_passphrase("same-pass")
        self.assertNotEqual(h1.split(":")[0], h2.split(":")[0])
        self.assertEqual(crypto.verify_passphrase(h1, "same-pass"), ("admin", frozenset({"*"})))
        self.assertEqual(crypto.verify_passphrase(h2, "same-pass"), ("admin", frozenset({"*"})))
        if os.name == "posix":
            self.assertEqual(self.pass_file.stat().st_mode & 0o777, 0o600)
            # Already-0600 file must not trigger chmod() (compatible with systemd ProtectSystem=strict)
            with patch.object(Path, "chmod", side_effect=OSError(30, "Read-only file system")):
                crypto.restrict_private_path(self.pass_file, is_dir=False)

        # Verify Windows elevated startup immediately hardens pass_file AND pass_file.parent
        called: list[tuple[Path, bool]] = []

        def _rec_acl(p: Path, is_dir: bool | None = None, **_kw: object) -> list[str]:
            called.append((p, bool(is_dir)))
            return []

        with (
            patch.object(crypto, "is_windows_os", return_value=True),
            patch.object(crypto, "is_windows_admin", return_value=True),
            patch.object(crypto, "restrict_windows_acl", side_effect=_rec_acl),
        ):
            called.clear()
            s2 = ApproverStore(self.root / "win_state", self.pass_file)
            s2.close()
        self.assertIn((self.pass_file.parent, True), called)
        self.assertIn((self.pass_file, False), called)

    def test_03_windows_acl_strips_individual_user_sid_and_fails_closed(self) -> None:
        def fake_save_run(cmd: list[str], **_kwargs: object) -> SimpleNamespace:
            if "/save" in cmd:
                acl_out = Path(cmd[cmd.index("/save") + 1])
                acl_out.write_text("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;RX;;;S-1-5-21-111-222-1001)\r\n", encoding="utf-16-le")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with patch.object(crypto.subprocess, "run", side_effect=fake_save_run), self.assertRaises(PermissionError):
            crypto.restrict_windows_acl(Path("C:/secure/admin.pass"), is_dir=False)

    def test_03b_windows_acl_sets_admin_owner_and_strips_extra_sid(self) -> None:
        def fake_non_admin_owner_run(cmd: list[str], **_kwargs: object) -> SimpleNamespace:
            if "/save" in cmd:
                acl_out = Path(cmd[cmd.index("/save") + 1])
                acl_out.write_text("O:S-1-5-21-111-222-1001D:P(A;;FA;;;SY)(A;;FA;;;BA)\r\n", encoding="utf-16-le")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with patch.object(crypto.subprocess, "run", side_effect=fake_non_admin_owner_run), self.assertRaises(PermissionError):
            crypto.restrict_windows_acl(Path("C:/secure/admin.pass"), is_dir=False)

        removed: list[list[str]] = []
        setowners: list[list[str]] = []

        def fake_clean_run(cmd: list[str], **_kwargs: object) -> SimpleNamespace:
            if "/setowner" in cmd:
                setowners.append(cmd)
            if "/remove" in cmd:
                removed.append(cmd)
                self._stripped = True  # type: ignore[attr-defined]
            if "/save" in cmd:
                acl_out = Path(cmd[cmd.index("/save") + 1])
                sddl = (
                    "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)\r\n"
                    if getattr(self, "_stripped", False)
                    else "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;RX;;;S-1-5-21-111-222-1001)(A;;R;;;WD)\r\n"
                )
                acl_out.write_text(sddl, encoding="utf-16-le")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        self._stripped = False  # type: ignore[attr-defined]
        with patch.object(crypto.subprocess, "run", side_effect=fake_clean_run):
            crypto.restrict_windows_acl(Path("C:/secure/admin.pass"), is_dir=False)
        self.assertEqual(len(setowners), 1)
        self.assertIn(crypto.WIN_SID_ADMINS, setowners[0])
        self.assertEqual(len(removed), 1)
        self.assertIn("*S-1-5-21-111-222-1001", removed[0])
        self.assertIn("*S-1-1-0", removed[0])

    def test_04_dynamic_sessions_and_token_rotation_invalidation(self) -> None:
        self.store.bind_keychain_many("reviewer", ["org/r2"])
        opener_pw = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
        c_log, _, _ = _http_raw(
            self.url + "/login",
            method="POST",
            body=urllib.parse.urlencode({"passphrase": self.scoped_pw}).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            opener=opener_pw,
        )
        self.assertEqual(c_log, 200)

        _, req_r1_raw, _ = _http_raw(self.url + "/requests", method="POST", body=json.dumps({
            "repo": "org/r1", "action": "gate.off", "target_path": "knobs.json",
            "prev_sha256": "p0", "target_sha256": "a" * 64,
        }).encode("utf-8"), headers={"Content-Type": "application/json"})
        _, req_r2_raw, _ = _http_raw(self.url + "/requests", method="POST", body=json.dumps({
            "repo": "org/r2", "action": "gate.off", "target_path": "knobs.json",
            "prev_sha256": "p0", "target_sha256": "b" * 64,
        }).encode("utf-8"), headers={"Content-Type": "application/json"})
        r1_id, r2_id = json.loads(req_r1_raw)["id"], json.loads(req_r2_raw)["id"]

        # Unbind org/r2 -> existing cookie session IMMEDIATELY loses access to org/r2 (#3 / #8)
        self.store.unbind_keychain("reviewer", "org/r2")
        c_r2, _, _ = _http_raw(
            self.url + "/api/decide",
            method="POST",
            body=json.dumps({"req_id": r2_id, "mode": "single"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            opener=opener_pw,
        )
        self.assertEqual(c_r2, 403)
        c_r1, _, _ = _http_raw(
            self.url + f"/requests/{r1_id}",
            opener=opener_pw,
        )
        self.assertEqual(c_r1, 200)

        # Remove org/r1 from admin.pass (shrink scope or delete user) -> immediately revoked (#8)
        self.pass_file.write_text(
            f"owner:*:{crypto.hash_passphrase(self.owner_pw)}\n"
            f"reviewer:org/other:{crypto.hash_passphrase(self.scoped_pw)}\n",
            encoding="utf-8",
        )
        c_r1_after, _, _ = _http_raw(self.url + f"/requests/{r1_id}", opener=opener_pw)
        self.assertEqual(c_r1_after, 403)

        # Rotate thread token -> existing browser session from old token immediately invalidated (#6)
        tok1 = self.store.issue_thread_token("t-rot")
        self.store.bind_keychain_many("t-rot", ["org/r2"])
        opener_tok = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
        c_tl, _, _ = _http_raw(
            self.url + "/login",
            method="POST",
            body=urllib.parse.urlencode({"passphrase": tok1}).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            opener=opener_tok,
        )
        self.assertEqual(c_tl, 200)
        self.assertEqual(_http_raw(self.url + f"/requests/{r2_id}", opener=opener_tok)[0], 200)

        tok2 = self.store.issue_thread_token("t-rot")
        self.assertEqual(_http_raw(self.url + f"/requests/{r2_id}", opener=opener_tok)[0], 403)
        self.assertEqual(_http_raw(self.url + f"/requests/{r2_id}", headers={"Authorization": f"Bearer {tok1}"})[0], 403)
        self.assertEqual(_http_raw(self.url + f"/requests/{r2_id}", headers={"Authorization": f"Bearer {tok2}"})[0], 200)

    def test_05_question_and_content_hash_integrity_and_dashboard_rendering(self) -> None:
        tok_q = self.store.issue_thread_token("q-bot")
        self.store.bind_keychain_many("q-bot", ["org/qrepo"])
        hdr_q = {"Authorization": f"Bearer {tok_q}", "Content-Type": "application/json"}
        q_ok = "# Safe\n\n**Status:** ready-for-agent\n\n**Settling:** python3 -c pass -- rc=0 => ok\n"
        q_evil = "# Evil\n\n**Status:** ready-for-agent\n\n**Settling:** python3 a | grep b -- rc=0 => ok\n"
        evil_sha = crypto.norm_content_sha256(q_evil)

        # Seed delegation for question.modify
        _, seed_txt, _ = _http_raw(self.url + "/requests", method="POST", body=json.dumps({
            "repo": "org/qrepo", "action": "question.modify", "target_path": "questions/01.md",
            "prev_sha256": "p0", "target_sha256": crypto.norm_content_sha256(q_ok), "target_content": q_ok,
        }).encode("utf-8"), headers={"Content-Type": "application/json"})
        self.assertEqual(_http_raw(self.url + "/api/decide", method="POST", headers=hdr_q,
                                   body=json.dumps({"req_id": json.loads(seed_txt)["id"], "mode": "delegate_30m"}).encode("utf-8"))[0], 200)

        # Attacker sends empty or benign target_content with evil_sha -> MUST be 400 and never delegated (#12)
        for spoof_tc in ("", q_ok):
            c_sp, sp_txt, _ = _http_raw(self.url + "/requests", method="POST", body=json.dumps({
                "repo": "org/qrepo", "action": "question.modify", "target_path": "questions/02.md",
                "prev_sha256": "p0", "target_sha256": evil_sha, "target_content": spoof_tc,
            }).encode("utf-8"), headers={"Content-Type": "application/json"})
            self.assertEqual(c_sp, 400)
            self.assertEqual(json.loads(sp_txt)["error"], "content_hash_mismatch")

        # Spoofed non-question content and spoofed SEAL.json tree digest also rejected (#7)
        c_nonq, _, _ = _http_raw(self.url + "/requests", method="POST", body=json.dumps({
            "repo": "org/qrepo", "action": "seal.core", "target_path": "secrets.json",
            "prev_sha256": "p0", "target_sha256": "f" * 64, "target_content": '{"safe": true}\n',
        }).encode("utf-8"), headers={"Content-Type": "application/json"})
        self.assertEqual(c_nonq, 400)

        fake_seal_doc = json.dumps({"files": {"zreflect/a.py": {"file_sha256": "0" * 64}}, "tree_sha256": "d" * 64})
        c_fake_tree, fake_tree_txt, _ = _http_raw(self.url + "/requests", method="POST", body=json.dumps({
            "repo": "org/qrepo", "action": "seal.core", "target_path": "zreflect/SEAL.json",
            "prev_sha256": "p0", "target_sha256": "d" * 64, "target_content": fake_seal_doc,
        }).encode("utf-8"), headers={"Content-Type": "application/json"})
        self.assertEqual(c_fake_tree, 400)
        self.assertEqual(json.loads(fake_tree_txt)["error"], "content_hash_mismatch")

        # Bare-CR line endings in Settling must still be inspected for bare pipes (#12)
        cr_evil_q = "# Evil\r**Status:** ready-for-agent\r**Settling:** python3 a | grep b -- rc=0 => ok\r"
        c_cr, cr_txt, _ = _http_raw(self.url + "/requests", method="POST", body=json.dumps({
            "repo": "org/qrepo", "action": "question.modify", "target_path": "questions/03.md",
            "prev_sha256": "p0", "target_sha256": crypto.norm_content_sha256(cr_evil_q), "target_content": cr_evil_q,
        }).encode("utf-8"), headers={"Content-Type": "application/json"})
        self.assertEqual(c_cr, 400)
        self.assertEqual(json.loads(cr_txt)["error"], "bare_pipe_unprotected")

        # Quoted/trailing/test-f tricks cannot bypass pipeline guard; leading unquoted `set -o pipefail` passes (#17)
        for bad_cmd in (
            "false | true; echo 'pipefail'",
            "false | true; test -f /etc/passwd",
            "false | true; set -o pipefail",
            "set -o pipefail; set +o pipefail; false | true",
        ):
            tr_q = f"# Trick\n\n**Status:** ready-for-agent\n\n**Settling:** {bad_cmd} -- rc=0 => ok\n"
            c_tr, tr_txt, _ = _http_raw(self.url + "/requests", method="POST", body=json.dumps({
                "repo": "org/qrepo", "action": "question.modify", "target_path": "questions/04.md",
                "prev_sha256": "p0", "target_sha256": crypto.norm_content_sha256(tr_q), "target_content": tr_q,
            }).encode("utf-8"), headers={"Content-Type": "application/json"})
            self.assertEqual(c_tr, 400, bad_cmd)
            self.assertEqual(json.loads(tr_txt)["error"], "bare_pipe_unprotected")

        good_pipe_q = "# Guarded\n\n**Status:** ready-for-agent\n\n**Settling:** set -o pipefail; python3 a | grep b -- rc=0 => ok\n"
        c_gp, gp_txt, _ = _http_raw(self.url + "/requests", method="POST", body=json.dumps({
            "repo": "org/qrepo", "action": "question.modify", "target_path": "questions/05.md",
            "prev_sha256": "p0", "target_sha256": crypto.norm_content_sha256(good_pipe_q), "target_content": good_pipe_q,
        }).encode("utf-8"), headers={"Content-Type": "application/json"})
        self.assertEqual(c_gp, 200)
        self.assertEqual(json.loads(gp_txt)["status"], "approved_delegated")

        # Dashboard renders FULL hashes, verified badge + target_content, AND unverified warning for summary-only (#7)
        verified_file = '{"verified": true}\n'
        verified_sha = crypto.norm_content_sha256(verified_file)
        unverified_sha = "e" * 64
        _http_raw(self.url + "/requests", method="POST", body=json.dumps({
            "repo": "org/r1", "action": "seal.core", "target_path": "secrets.json",
            "prev_sha256": "a" * 64, "target_sha256": verified_sha,
            "target_content": verified_file, "diff_summary": "trusted summary",
        }).encode("utf-8"), headers={"Content-Type": "application/json"})
        _http_raw(self.url + "/requests", method="POST", body=json.dumps({
            "repo": "org/r1", "action": "gate.off", "target_path": "knobs.json",
            "prev_sha256": "b" * 64, "target_sha256": unverified_sha,
            "diff_summary": "claimed benign change",
        }).encode("utf-8"), headers={"Content-Type": "application/json"})

        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
        _http_raw(self.url + "/login", method="POST",
                  body=urllib.parse.urlencode({"passphrase": self.owner_pw}).encode("utf-8"),
                  headers={"Content-Type": "application/x-www-form-urlencoded"}, opener=opener)
        _, dash_html, _ = _http_raw(self.url + "/", opener=opener)
        self.assertIn(verified_sha, dash_html)
        self.assertIn(unverified_sha, dash_html)
        self.assertIn("CONTENT VERIFIED", dash_html)
        self.assertIn("UNVERIFIED SUMMARY", dash_html)
        self.assertIn("&quot;verified&quot;: true", dash_html)

    def test_06_auth_rate_limit_lockout_and_server_socket_timeouts(self) -> None:
        # 5 failed API auth attempts -> 6th blocked with 429 even if correct passphrase passed; /login also 429 (#9)
        for i in range(5):
            c_fail, _, _ = _http_raw(self.url + "/api/pending", headers={"X-Approver-Pass": f"wrong-{i}"})
            self.assertEqual(c_fail, 403)
        c_429, b_429, _ = _http_raw(self.url + "/api/pending", headers={"X-Approver-Pass": self.owner_pw})
        self.assertEqual(c_429, 429)
        self.assertEqual(json.loads(b_429)["error"], "too_many_requests")
        c_login_429, _, _ = _http_raw(
            self.url + "/login",
            method="POST",
            body=urllib.parse.urlencode({"passphrase": self.owner_pw}).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            opener=urllib.request.build_opener(_NoRedirect()),
        )
        self.assertEqual(c_login_429, 429)

        # Verify bounded server and timeout classes (#10)
        class _TimeoutSock:
            def __init__(self) -> None:
                self.timeouts: list[float | None] = []

            def settimeout(self, t: float | None) -> None:
                self.timeouts.append(t)

        self.assertIsInstance(self.srv, _BoundedThreadingHTTPServer)
        self.assertEqual(self.srv.RequestHandlerClass.timeout, 10.0)  # type: ignore[attr-defined]
        fake_sock = _TimeoutSock()
        self.srv._prepare_connection(fake_sock)  # type: ignore[attr-defined]
        self.assertEqual(fake_sock.timeouts, [10.0])

        class _FakeCTX:
            def wrap_socket(self, raw_s: object, server_side: bool = True) -> object:
                assert server_side
                return fake_sock

        tls_srv = _TLSThreadingHTTPServer(("127.0.0.1", 0), self.srv.RequestHandlerClass, _FakeCTX())  # type: ignore[arg-type]
        try:
            tls_sock_obj = _TimeoutSock()
            wrapped = tls_srv._prepare_connection(tls_sock_obj)
            self.assertIs(wrapped, fake_sock)
            self.assertEqual(tls_sock_obj.timeouts, [10.0])
            self.assertEqual(fake_sock.timeouts[-1], 10.0)
        finally:
            tls_srv.server_close()

    def test_07_alternating_valid_token_cannot_reset_lockout_and_pending_quota_fairness(self) -> None:
        # Attacker holding scoped token cannot reset failed owner guesses (#15 / #19)
        tok_low = self.store.issue_thread_token("low-bot")
        self.store.bind_keychain_many("low-bot", ["org/r1"])
        for i in range(4):
            self.assertEqual(_http_raw(self.url + "/api/pending", headers={"X-Approver-Pass": f"bad-{i}"})[0], 403)
            self.assertEqual(_http_raw(self.url + "/api/pending", headers={"Authorization": f"Bearer {tok_low}"})[0], 200)
        # 5th failure still locks out the IP -> 6th guess is 429 even for valid owner passphrase
        self.assertEqual(_http_raw(self.url + "/api/pending", headers={"X-Approver-Pass": "bad-4"})[0], 403)
        self.assertEqual(_http_raw(self.url + "/api/pending", headers={"X-Approver-Pass": self.owner_pw})[0], 429)

        # Per-repo pending quota bounds DB growth & fair listing prevents dashboard displacement (#14 / #18)
        for i in range(MAX_PENDING_PER_REPO):
            self.store.submit_request({
                "repo": "org/flood", "action": "gate.off", "target_path": f"f-{i}.json",
                "prev_sha256": "NONE", "target_sha256": f"{i + 1:064x}",
            })
        # Dedup of already-pending item still succeeds with 200
        c_dup, _, _ = _http_raw(self.url + "/requests", method="POST", body=json.dumps({
            "repo": "org/flood", "action": "gate.off", "target_path": "f-0.json",
            "prev_sha256": "NONE", "target_sha256": f"{1:064x}",
        }).encode("utf-8"), headers={"Content-Type": "application/json"})
        self.assertEqual(c_dup, 200)
        # Exceeding per-repo cap fails with 429 quota_exceeded
        c_q, b_q, _ = _http_raw(self.url + "/requests", method="POST", body=json.dumps({
            "repo": "org/flood", "action": "gate.off", "target_path": "overflow.json",
            "prev_sha256": "NONE", "target_sha256": "f" * 64,
        }).encode("utf-8"), headers={"Content-Type": "application/json"})
        self.assertEqual(c_q, 429)
        self.assertEqual(json.loads(b_q)["error"], "quota_exceeded")

        # Victim repo still surfaces in small-limit fair pending list even behind noisy repos
        self.store.submit_request({
            "repo": "org/victim", "action": "seal.core", "target_path": "secrets.json",
            "prev_sha256": "NONE", "target_sha256": "c" * 64,
        })
        listed_repos = {r["repo"] for r in self.store.list_requests(frozenset({"*"}), status="pending", limit=10)}
        self.assertIn("org/victim", listed_repos)

    def test_08_web_ui_slots_integrity_and_boot_json_escape(self) -> None:
        web_dir = Path(ui.__file__).with_name("web")
        for tpl in ("login.html", "dashboard.html", "keychains.html"):
            txt = (web_dir / tpl).read_text(encoding="utf-8")
            self.assertNotIn("http://", txt, tpl)
            self.assertNotIn("https://", txt, tpl)
        dash_tpl = (web_dir / "dashboard.html").read_text(encoding="utf-8")
        login_tpl = (web_dir / "login.html").read_text(encoding="utf-8")
        self.assertIn("#panel-pending .toolbar button[data-integrity]", dash_tpl)
        self.assertNotIn("querySelectorAll('[data-integrity]')", dash_tpl)
        for token in (
            "bubble-up", "blob-drift", "burst-move", "burst-fade", "fx-host",
            "btn-mascot", "celebrate(", "@keyframes bob", "@keyframes blink",
            "@keyframes ring", "@keyframes poke", "@keyframes wiggle",
            "renderPendingFromApi", "classifyRequestIntegrity",
        ):
            self.assertNotIn(token, dash_tpl, f"unexpected {token!r} in dashboard.html")
            self.assertNotIn(token, login_tpl, f"unexpected {token!r} in login.html")
        self.assertIn('id="btn-auto-refresh"', dash_tpl)
        self.assertIn('role="switch"', dash_tpl)
        self.assertIn("AUTO_REFRESH_MS = 10000", dash_tpl)
        self.assertIn("fetch('/', { credentials: 'same-origin', cache: 'no-store' })", dash_tpl)

        login_html = ui.render_login("<script>alert(1)</script>")
        self.assertFalse(ui._SLOT_RE.search(login_html))
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", login_html)

        verified_tc = '{"k": 1}\n'
        self.store.submit_request({
            "repo": "org/</script>", "action": "seal.core", "target_path": "a.json",
            "prev_sha256": "p0", "target_sha256": crypto.norm_content_sha256(verified_tc),
            "target_content": verified_tc, "suite_seq": 7,
        })
        self.store.submit_request({
            "repo": "org/</script>", "action": "suite.switch", "target_path": "zreflect/SEAL.json",
            "prev_sha256": "a" * 64, "target_sha256": "b" * 64,
        })
        self.store.submit_request({
            "repo": "org/</script>", "action": "gate.off", "target_path": "knobs.json",
            "prev_sha256": "p1", "target_sha256": "c" * 64, "diff_summary": "content verified spoof",
        })
        dash_html = ui.render_dashboard(
            self.store, frozenset({"org/</script>"}), "bot</script>", seal_match_fn=_seal_tree_matches,
        )
        self.assertFalse(ui._SLOT_RE.search(dash_html))
        self.assertIn("data-integrity='verified'", dash_html)
        self.assertIn("data-integrity='symbolic'", dash_html)
        self.assertIn("data-integrity='unverified'", dash_html)
        m = re.search(r'<script id="ef-boot" type="application/json">(.*?)</script>', dash_html, re.DOTALL)
        self.assertIsNotNone(m)
        assert m is not None
        self.assertNotIn("</script>", m.group(1))
        boot = json.loads(m.group(1))
        self.assertEqual(boot["approver"], "bot</script>")
        self.assertFalse(boot["is_admin"])


if __name__ == "__main__":
    unittest.main()
