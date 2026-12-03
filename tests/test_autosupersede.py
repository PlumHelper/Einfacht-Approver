"""Tests for auto-superseding stale pending requests, batch decide, and withdraw."""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from approver.crypto import hash_passphrase
from approver.server import create_server
from approver.store import ApproverStore


def _http(url: str, *, method: str = "GET", body: dict | None = None,
          headers: dict[str, str] | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = dict(headers or {})
    if body is not None:
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class AutoSupersedeAndBatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        root = Path(self._td.name)
        pass_file = root / "admin.pass"
        pass_file.write_text(hash_passphrase("pw") + "\n", encoding="utf-8")
        self.store = ApproverStore(root / "state", pass_file)
        self.srv = create_server("127.0.0.1", 0, self.store)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.tok_a = self.store.issue_thread_token("thread-a")
        self.store.bind_keychain_many("thread-a", ["org/repo-a"])
        self.tok_b = self.store.issue_thread_token("thread-b")
        self.store.bind_keychain_many("thread-b", ["org/repo-b"])

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.store.close()
        self._td.cleanup()

    def test_auto_supersedes_pending_never_touches_denied(self) -> None:
        hdr_a = {"Authorization": f"Bearer {self.tok_a}"}
        # First draft denied -> rejected_duplicate must survive later revisions
        _, r_denied = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "question.modify",
            "target_path": "questions/01.md", "prev_sha256": "p0", "target_sha256": "bad1",
        })
        c_den, _ = _http(self.url + "/api/decide", method="POST", headers=hdr_a, body={
            "req_id": r_denied["id"], "mode": "deny", "deny_reason": "weakened",
        })
        self.assertEqual(c_den, 200)

        # Submit v2 then v3 for the same target -> v2 auto-superseded by v3, denied stays denied
        _, r2 = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "question.modify",
            "target_path": "questions/01.md", "prev_sha256": "p0", "target_sha256": "sha2",
        })
        _, r3 = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "question.modify",
            "target_path": "questions/01.md", "prev_sha256": "p0", "target_sha256": "sha3",
        })
        _, pending = _http(self.url + "/api/pending", headers=hdr_a)
        self.assertEqual([x["id"] for x in pending["requests"]], [r3["id"]])

        _, r2_after = _http(self.url + f"/requests/{r2['id']}", headers=hdr_a)
        self.assertEqual(r2_after["status"], "superseded")
        self.assertIn(r3["display_id"], r2_after["deny_reason"])

        # Resubmitting denied hash still triggers rejected_duplicate
        _, r_dup = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "question.modify",
            "target_path": "questions/01.md", "prev_sha256": "p0", "target_sha256": "bad1",
        })
        self.assertEqual(r_dup["status"], "rejected_duplicate")

    def test_batch_decide_atomic_and_withdraw_rbac(self) -> None:
        hdr_a = {"Authorization": f"Bearer {self.tok_a}"}
        hdr_b = {"Authorization": f"Bearer {self.tok_b}"}
        _, a1 = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "gate.off",
            "target_path": "knobs.json", "prev_sha256": "k0", "target_sha256": "k1",
        })
        _, a2 = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "gate.off",
            "target_path": "check_x.py", "prev_sha256": "on", "target_sha256": "off",
        })
        _, b1 = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-b", "action": "seal.core",
            "target_path": "zreflect/SEAL.json", "prev_sha256": "s0", "target_sha256": "s1",
        })

        # Mixed batch touching repo-b via repo-a token must 403 and roll back a1 too
        c_mix, _ = _http(self.url + "/api/decide-batch", method="POST", headers=hdr_a, body={
            "decisions": [{"req_id": a1["id"], "mode": "single"}, {"req_id": b1["id"], "mode": "single"}],
        })
        self.assertEqual(c_mix, 403)
        self.assertEqual(_http(self.url + f"/requests/{a1['id']}", headers=hdr_a)[1]["status"], "pending")

        # Homogeneous batch for repo-a commits atomically
        c_ok, res = _http(self.url + "/api/decide-batch", method="POST", headers=hdr_a, body={
            "decisions": [
                {"req_id": a1["id"], "mode": "single"},
                {"req_id": a2["id"], "mode": "deny", "deny_reason": "keep on"},
            ],
        })
        self.assertEqual(c_ok, 200)
        self.assertEqual([x["status"] for x in res["results"]], ["approved", "denied"])

        # Withdraw b1 requires repo-b scope; denied item a2 cannot be withdrawn
        self.assertEqual(_http(self.url + "/api/withdraw", method="POST", headers=hdr_a, body={"req_id": b1["id"]})[0], 403)
        c_w, w_res = _http(self.url + "/api/withdraw", method="POST", headers=hdr_b, body={
            "req_id": b1["id"], "reason": "reverted locally",
        })
        self.assertEqual(c_w, 200)
        self.assertEqual(w_res["status"], "withdrawn")
        _, a2_stay = _http(self.url + "/api/withdraw", method="POST", headers=hdr_a, body={"req_id": a2["id"]})
        self.assertEqual(a2_stay["status"], "denied")

    def test_get_receipts_readonly_filtered(self) -> None:
        hdr_a = {"Authorization": f"Bearer {self.tok_a}"}
        hdr_b = {"Authorization": f"Bearer {self.tok_b}"}
        _, p1 = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "seal.core",
            "target_path": "zreflect/SEAL.json", "prev_sha256": "p0", "target_sha256": "p1",
        })
        _, a_ok = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "seal.core",
            "target_path": "zreflect/SEAL.json", "prev_sha256": "p0", "target_sha256": "p2",
        })
        _, b_ok = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-b", "action": "gate.off",
            "target_path": "knobs.json", "prev_sha256": "on", "target_sha256": "off",
        })
        self.assertEqual(_http(self.url + "/api/decide", method="POST", headers=hdr_a,
                               body={"req_id": a_ok["id"], "mode": "single"})[0], 200)
        self.assertEqual(_http(self.url + "/api/decide", method="POST", headers=hdr_b,
                               body={"req_id": b_ok["id"], "mode": "single"})[0], 200)

        self.assertEqual(_http(self.url + "/receipts")[0], 400)
        code, rec_a = _http(self.url + "/receipts?repo=org/repo-a")
        self.assertEqual(code, 200)
        self.assertEqual(len(rec_a["receipts"]), 1)
        self.assertEqual(rec_a["receipts"][0]["target_sha256"], "p2")
        self.assertNotEqual(p1["id"], a_ok["id"])

    def test_batch_rollback_and_empty_mode_and_suite_supersede(self) -> None:
        hdr_a = {"Authorization": f"Bearer {self.tok_a}"}
        _, r1 = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "gate.off",
            "target_path": "check_x.py", "prev_sha256": "on", "target_sha256": "off",
        })
        # Batch with delegate_30m followed by invalid empty mode="" -> 400 and rolls back delegation too
        c_bad, _ = _http(self.url + "/api/decide-batch", method="POST", headers=hdr_a, body={
            "decisions": [
                {"req_id": r1["id"], "mode": "delegate_30m"},
                {"req_id": r1["id"], "mode": ""},
            ],
        })
        self.assertEqual(c_bad, 400)
        self.assertEqual(_http(self.url + f"/requests/{r1['id']}", headers=hdr_a)[1]["status"], "pending")
        _, del_resp = _http(self.url + "/api/delegations", headers=hdr_a)
        self.assertEqual(del_resp["delegations"], [])

        # Missing req_id rolls back prior valid decision
        c_404, _ = _http(self.url + "/api/decide-batch", method="POST", headers=hdr_a, body={
            "decisions": [
                {"req_id": r1["id"], "mode": "single"},
                {"req_id": "req-missing-999", "mode": "single"},
            ],
        })
        self.assertEqual(c_404, 404)
        self.assertEqual(_http(self.url + f"/requests/{r1['id']}", headers=hdr_a)[1]["status"], "pending")

        # key.rotate: newer request on same target supersedes earlier pending request
        _, kr1 = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "key.rotate", "suite_seq": 2,
            "target_path": "ANCHORS.json", "prev_sha256": "t1", "target_sha256": "t2",
        })
        _, kr2a = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "key.rotate", "suite_seq": 3,
            "target_path": "ANCHORS.json", "prev_sha256": "t1", "target_sha256": "t3a",
        })
        _, kr2b = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "key.rotate", "suite_seq": 3,
            "target_path": "ANCHORS.json", "prev_sha256": "t1", "target_sha256": "t3b",
        })
        self.assertEqual(_http(self.url + f"/requests/{kr1['id']}", headers=hdr_a)[1]["status"], "superseded")
        self.assertEqual(_http(self.url + f"/requests/{kr2a['id']}", headers=hdr_a)[1]["status"], "superseded")
        self.assertEqual(_http(self.url + f"/requests/{kr2b['id']}", headers=hdr_a)[1]["status"], "pending")

        # Empty withdraw returns 400; withdrawing kr2b then resubmitting creates fresh pending
        self.assertEqual(_http(self.url + "/api/withdraw", method="POST", headers=hdr_a, body={"req_id": ""})[0], 400)
        self.assertEqual(_http(self.url + "/api/withdraw", method="POST", headers=hdr_a, body={"req_id": kr2b["id"]})[0], 200)
        _, kr2b_again = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "key.rotate", "suite_seq": 3,
            "target_path": "ANCHORS.json", "prev_sha256": "t1", "target_sha256": "t3b",
        })
        self.assertEqual(kr2b_again["status"], "pending")
        self.assertNotEqual(kr2b_again["id"], kr2b["id"])

    def test_get_receipts_excludes_revoked_expired_and_survives_over_200_rows(self) -> None:
        hdr_a = {"Authorization": f"Bearer {self.tok_a}"}
        hdr_admin = {"X-Approver-Pass": "pw"}
        # One delegate_30m receipt whose delegation gets revoked, plus one valid receipt
        _, r_del_seed = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "question.modify",
            "target_path": "questions/01.md", "prev_sha256": "a0", "target_sha256": "a1",
        })
        self.assertEqual(_http(self.url + "/api/decide", method="POST", headers=hdr_a, body={
            "req_id": r_del_seed["id"], "mode": "delegate_30m",
        })[0], 200)
        del_id = _http(self.url + f"/requests/{r_del_seed['id']}", headers=hdr_a)[1]["receipt"]["delegation_id"]
        _, r_del_child = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "question.modify",
            "target_path": "questions/02.md", "prev_sha256": "b0", "target_sha256": "b1",
        })
        self.assertEqual(r_del_child["status"], "approved_delegated")

        _, r_keep = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "seal.core",
            "target_path": "zreflect/SEAL.json", "prev_sha256": "s0", "target_sha256": "s_keep",
        })
        self.assertEqual(_http(self.url + "/api/decide", method="POST", headers=hdr_a, body={
            "req_id": r_keep["id"], "mode": "single",
        })[0], 200)

        # Revoke delegation (must hide both r_del_seed and r_del_child)
        self.assertEqual(_http(self.url + "/api/revoke", method="POST", headers=hdr_admin, body={"id": del_id})[0], 200)

        # Insert 205 newer expired approved rows directly via store to verify LIMIT 200 doesn't evict r_keep
        with self.store._tx() as c:
            for idx in range(205):
                rec = {"id": f"rec-exp-{idx}", "expires_at": 1000}
                c.execute(
                    """INSERT INTO requests(id, display_id, repo, agent_id, action, target_path,
                           prev_sha256, target_sha256, diff_summary, target_content, status,
                           decided_by, receipt_json, created_at, decided_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (f"req-exp-{idx}", f"org/repo-a#{900 + idx}", "org/repo-a", "a",
                     "question.modify", f"questions/exp_{idx}.md", "p0", f"t{idx}", "", "",
                     "approved", "admin", json.dumps(rec), 2_000_000_000 + idx, 2_000_000_000 + idx),
                )

        code, rec_a = _http(self.url + "/receipts?repo=org/repo-a")
        self.assertEqual(code, 200)
        targets = [x["target_sha256"] for x in rec_a["receipts"]]
        self.assertEqual(targets, ["s_keep"])

    def test_get_request_item_requires_auth_and_repo_scope(self) -> None:
        _, req_a = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "seal.core",
            "target_path": "secrets.json", "prev_sha256": "p0", "target_sha256": "p1",
            "target_content": '{"secret": true}',
        })
        self.assertEqual(_http(self.url + f"/requests/{req_a['id']}")[0], 403)
        self.assertEqual(_http(self.url + "/requests/org%2Frepo-a%231")[0], 403)
        self.assertEqual(_http(self.url + f"/requests/{req_a['id']}", headers={"Authorization": f"Bearer {self.tok_b}"})[0], 403)
        code, got = _http(self.url + f"/requests/{req_a['id']}", headers={"Authorization": f"Bearer {self.tok_a}"})
        self.assertEqual(code, 200)
        self.assertEqual(got["target_content"], '{"secret": true}')
        self.assertEqual(_http(self.url + "/requests/req-does-not-exist", headers={"Authorization": f"Bearer {self.tok_a}"})[0], 404)

    def test_cli_admin_commands(self) -> None:
        import contextlib
        import io
        import unittest.mock

        from approver.cli import main as cli_main
        from approver.crypto import verify_passphrase

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir, pass_file = root / "state", root / "admin.pass"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main([
                    "--state-dir", str(state_dir), "--pass-file", str(pass_file),
                    "--issue-thread-token", "t1", "--repos", "org/a,org/b",
                ])
            self.assertEqual(rc, 0)
            self.assertTrue(buf.getvalue().strip().startswith("ef-tok-"))

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                cli_main(["--state-dir", str(state_dir), "--pass-file", str(pass_file), "--bind-keychain", "t1", "org/c"])
                cli_main(["--state-dir", str(state_dir), "--pass-file", str(pass_file), "--list-keychains"])
            self.assertIn("t1: org/a, org/b, org/c", buf.getvalue())

            buf = io.StringIO()
            with unittest.mock.patch("sys.stdin", io.StringIO("my-pw\n")), contextlib.redirect_stdout(buf):
                self.assertEqual(cli_main(["--hash-pass"]), 0)
            self.assertEqual(verify_passphrase(buf.getvalue(), "my-pw"), ("admin", frozenset({"*"})))

    def test_reconcile_requests_sweeps_orphans_preserves_ids_and_other_statuses(self) -> None:
        hdr_a = {"Authorization": f"Bearer {self.tok_a}"}
        hdr_b = {"Authorization": f"Bearer {self.tok_b}"}

        # Denied, approved, and cross-repo pending requests must all survive reconcile untouched
        _, r_denied = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "gate.off", "target_path": "knobs.json",
            "prev_sha256": "k0", "target_sha256": "badk",
        })
        self.assertEqual(_http(self.url + "/api/decide", method="POST", headers=hdr_a,
                               body={"req_id": r_denied["id"], "mode": "deny", "deny_reason": "nope"})[0], 200)

        _, r_ok = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "seal.core", "target_path": "reflect-local/hook.py",
            "prev_sha256": "h0", "target_sha256": "h1",
        })
        self.assertEqual(_http(self.url + "/api/decide", method="POST", headers=hdr_a,
                               body={"req_id": r_ok["id"], "mode": "single"})[0], 200)

        _, r_other = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-b", "action": "gate.off", "target_path": "knobs.json",
            "prev_sha256": "o0", "target_sha256": "o1",
        })

        # Initial pending queue for org/repo-a: A (q1), B (q2), plus same-target action seal.core on SEAL.json
        item_a = {"action": "question.modify", "target_path": "questions/01.md", "prev_sha256": "q1a", "target_sha256": "q1b"}
        item_b = {"action": "question.modify", "target_path": "questions/02.md", "prev_sha256": "q2a", "target_sha256": "q2b"}
        item_seal = {"action": "seal.core", "target_path": "zreflect/SEAL.json", "prev_sha256": "s1", "target_sha256": "s2"}
        c1, rec1 = _http(self.url + "/requests/reconcile", method="POST",
                         body={"repo": "org/repo-a", "items": [item_a, item_b, item_seal]})
        self.assertEqual(c1, 200)
        self.assertEqual(rec1["created_count"], 3)
        a_id, a_disp = rec1["results"][0]["id"], rec1["results"][0]["display_id"]
        b_id, seal_id = rec1["results"][1]["id"], rec1["results"][2]["id"]

        # Reconcile invalid batch upfront -> 400 with ZERO mutations to queue
        bad_q = {"action": "question.create", "target_path": "questions/03.md", "prev_sha256": "NONE",
                 "target_sha256": "q3", "target_content": "**Settling:** python3 x | grep y\n"}
        c_bad, err_bad = _http(self.url + "/requests/reconcile", method="POST",
                               body={"repo": "org/repo-a", "items": [{"action": "gate.off", "target_path": "x.py",
                                                                        "prev_sha256": "on", "target_sha256": "off"}, bad_q]})
        self.assertEqual(c_bad, 400)
        self.assertEqual(err_bad["error"], "bare_pipe_unprotected")
        _, pend_unchanged = _http(self.url + "/api/pending", headers=hdr_a)
        self.assertEqual({x["id"] for x in pend_unchanged["requests"]}, {a_id, b_id, seal_id})

        # Revert B locally, switch zreflect/SEAL.json action seal.core -> suite.switch, add C, and re-submit denied knobs
        item_sw = {"action": "suite.switch", "target_path": "zreflect/SEAL.json", "prev_sha256": "s1", "target_sha256": "sw2"}
        item_c = {"action": "question.create", "target_path": "questions/03.md", "prev_sha256": "NONE", "target_sha256": "q3b"}
        item_den = {"action": "gate.off", "target_path": "knobs.json", "prev_sha256": "k0", "target_sha256": "badk"}
        c2, rec2 = _http(self.url + "/requests/reconcile", method="POST",
                         body={"repo": "org/repo-a", "items": [item_a, item_sw, item_c, item_den]})
        self.assertEqual(c2, 200)
        self.assertEqual(rec2["results"][0]["id"], a_id)
        self.assertEqual(rec2["results"][0]["display_id"], a_disp)
        self.assertEqual(rec2["results"][3]["status"], "rejected_duplicate")
        self.assertEqual(rec2["superseded_count"], 2)

        self.assertEqual(_http(self.url + f"/requests/{b_id}", headers=hdr_a)[1]["status"], "superseded")
        self.assertEqual(_http(self.url + f"/requests/{seal_id}", headers=hdr_a)[1]["status"], "superseded")
        self.assertEqual(_http(self.url + f"/requests/{r_denied['id']}", headers=hdr_a)[1]["status"], "denied")

        # Empty reconcile wipes remaining pending for repo-a, preserving approved receipts and repo-b pending
        c3, rec3 = _http(self.url + "/requests/reconcile", method="POST", body={"repo": "org/repo-a", "items": []})
        self.assertEqual(c3, 200)
        self.assertEqual(rec3["superseded_count"], 3)
        self.assertEqual(_http(self.url + "/api/pending", headers=hdr_a)[1]["requests"], [])
        self.assertEqual([x["id"] for x in _http(self.url + "/api/pending", headers=hdr_b)[1]["requests"]], [r_other["id"]])
        self.assertEqual(len(_http(self.url + "/receipts?repo=org/repo-a")[1]["receipts"]), 1)


if __name__ == "__main__":
    unittest.main()
