"""Tests for standalone stdlib HTTP client `approver/client.py` (`einfacht-approve`)."""
from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from unittest.mock import patch

from approver import client
from approver.crypto import hash_passphrase, norm_content_sha256
from approver.server import create_server
from approver.store import ApproverStore


def _submit(url: str, body: dict) -> dict:
    req = urllib.request.Request(
        url + "/requests",
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


class ClientCLITests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        pass_file = self.root / "admin.pass"
        pass_file.write_text(hash_passphrase("admin-pw") + "\n", encoding="utf-8")
        self.store = ApproverStore(self.root / "state", pass_file)
        self.srv = create_server("127.0.0.1", 0, self.store)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.tok_a = self.store.issue_thread_token("agent-a")
        self.store.bind_keychain_many("agent-a", ["org/a1", "org/a2"])
        self.tok_b = self.store.issue_thread_token("agent-b")
        self.store.bind_keychain_many("agent-b", ["org/b1"])

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.store.close()
        self._td.cleanup()

    def _run_cli(self, argv: list[str], *, stdin_text: str | None = None,
                 env: dict[str, str] | None = None) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        ctx_env = patch.dict("os.environ", env or {}, clear=False)
        ctx_in = patch("sys.stdin", io.StringIO(stdin_text)) if stdin_text is not None else contextlib.nullcontext()
        with ctx_env, ctx_in, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = client.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_list_show_approve_deny_revoke_json_and_human(self) -> None:
        tc = '{"k": 1}\n'
        r1 = _submit(self.url, {
            "repo": "org/a1", "action": "seal.core", "target_path": "f1.json",
            "prev_sha256": "p0", "target_sha256": norm_content_sha256(tc), "target_content": tc,
        })
        r2 = _submit(self.url, {
            "repo": "org/a2", "action": "gate.off", "target_path": "knobs.json",
            "prev_sha256": "on", "target_sha256": "off",
        })
        r_other = _submit(self.url, {
            "repo": "org/b1", "action": "gate.off", "target_path": "knobs.json",
            "prev_sha256": "on", "target_sha256": "off",
        })

        # list pending scoped to agent-a + client-side --repo filter + flags after subcommand
        rc, out, err = self._run_cli(["--url", self.url, "--token", self.tok_a, "list", "--json"])
        self.assertEqual((rc, err), (0, ""))
        data = json.loads(out)
        self.assertEqual({x["id"] for x in data["requests"]}, {r1["id"], r2["id"]})

        rc, out, _ = self._run_cli(["list", "--url", self.url, "--token", self.tok_a, "--repo", "org/a1"])
        self.assertEqual(rc, 0)
        self.assertIn(r1["id"], out)
        self.assertNotIn(r2["id"], out)

        # show by display_id (contains '/' and '#')
        rc, out, _ = self._run_cli(["--url", self.url, "--token", self.tok_a, "show", r1["display_id"], "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["target_content"], tc)

        # cross-repo 403 error on show and approve
        rc, _, err = self._run_cli(["--url", self.url, "--token", self.tok_a, "show", r_other["id"]])
        self.assertEqual(rc, 1)
        self.assertIn("HTTP 403", err)
        rc, _, err = self._run_cli(["--url", self.url, "--token", self.tok_a, "approve", r_other["id"]])
        self.assertEqual(rc, 1)
        self.assertIn("HTTP 403", err)

        # approve r1 & deny r2
        rc, out, _ = self._run_cli(["--url", self.url, "--token", self.tok_a, "approve", r1["id"], "--json"])
        self.assertEqual(rc, 0)
        app_res = json.loads(out)
        self.assertEqual(app_res["status"], "approved")
        rec_id = app_res["receipt"]["id"]

        rc, out, _ = self._run_cli(["--url", self.url, "--token", self.tok_a, "deny", r2["id"], "--reason", "nope"])
        self.assertEqual(rc, 0)
        self.assertIn("denied", out)
        self.assertIn("reason=nope", out)

        # list --status all includes approved & denied
        rc, out, _ = self._run_cli(["--url", self.url, "--token", self.tok_a, "list", "--status", "all", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual({x["status"] for x in json.loads(out)["requests"]}, {"approved", "denied"})

        # revoke own receipt works for repo-scoped token; unknown id fails 403
        rc, out, _ = self._run_cli(["--url", self.url, "--token", self.tok_a, "revoke", rec_id, "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out), {"revoked": rec_id})
        rc, _, err = self._run_cli(["--url", self.url, "--token", self.tok_a, "revoke", "unknown-999"])
        self.assertEqual(rc, 1)
        self.assertIn("HTTP 403", err)

        # revoke arbitrary id works with admin passphrase via --pass-stdin
        rc, out, _ = self._run_cli(
            ["--url", self.url, "--pass-stdin", "revoke", "unknown-999"],
            stdin_text="admin-pw\n",
        )
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip(), "revoked unknown-999")

    def test_batch_withdraw_auth_sources_and_standalone(self) -> None:
        r1 = _submit(self.url, {
            "repo": "org/a1", "action": "gate.off", "target_path": "f1.json",
            "prev_sha256": "on", "target_sha256": "off",
        })
        r2 = _submit(self.url, {
            "repo": "org/a1", "action": "gate.off", "target_path": "f2.json",
            "prev_sha256": "on", "target_sha256": "off",
        })
        r3 = _submit(self.url, {
            "repo": "org/a1", "action": "gate.off", "target_path": "f3.json",
            "prev_sha256": "on", "target_sha256": "off",
        })

        tok_file = self.root / "tok.txt"
        tok_file.write_text(self.tok_a + "\n", encoding="utf-8")
        pw_file = self.root / "pw.txt"
        pw_file.write_text("admin-pw\n", encoding="utf-8")

        # batch approve with --token-file
        rc, out, _ = self._run_cli([
            "--url", self.url, "--token-file", str(tok_file),
            "batch", "approve", r1["id"], r2["id"], "--json",
        ])
        self.assertEqual(rc, 0)
        self.assertEqual([x["status"] for x in json.loads(out)["results"]], ["approved", "approved"])

        # withdraw with --pass-file
        rc, out, _ = self._run_cli([
            "--url", self.url, "--pass-file", str(pw_file),
            "withdraw", r3["id"], "--reason", "obsolete",
        ])
        self.assertEqual(rc, 0)
        self.assertIn("withdrawn", out)

        # no auth header gives 403 with helpful hint; invalid URL scheme rejected
        rc, _, err = self._run_cli(["--url", self.url, "list"])
        self.assertEqual(rc, 1)
        self.assertIn("APPROVER_TOKEN", err)
        rc, _, err = self._run_cli(["--url", "file:///etc/passwd", "list"])
        self.assertEqual(rc, 1)
        self.assertIn("invalid --url", err)

        # Verify standalone execution with no package on PYTHONPATH (works cross-platform)
        client_script = Path(client.__file__).resolve()
        proc = subprocess.run(
            [sys.executable, str(client_script), "--url", self.url, "--token", self.tok_a, "list", "--json"],
            cwd=tempfile.gettempdir(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["requests"], [])


if __name__ == "__main__":
    unittest.main()
