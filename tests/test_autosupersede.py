"""Tests for immutable pending requests, 404 reconcile removal, batch decide, and withdraw."""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from approver.crypto import hash_passphrase, norm_content_sha256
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

    def test_pending_requests_immutable_and_never_touch_denied(self) -> None:
        hdr_a = {"Authorization": f"Bearer {self.tok_a}"}
        q_bad = "# Q1 bad\n\n**Status:** pending\n"
        q_v2 = "# Q1 v2\n\n**Status:** ready-for-agent\n\n**Settling:** python3 -c pass -- rc=0 => ok\n"
        q_v3 = "# Q1 v3\n\n**Status:** ready-for-agent\n\n**Settling:** python3 -c pass -- rc=0 => ok\n"
        # First draft denied -> rejected_duplicate must survive later revisions
        _, r_denied = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "question.modify",
            "target_path": "questions/01.md", "prev_sha256": "p0",
            "target_sha256": norm_content_sha256(q_bad), "target_content": q_bad,
        })
        c_den, _ = _http(self.url + "/api/decide", method="POST", headers=hdr_a, body={
            "req_id": r_denied["id"], "mode": "deny", "deny_reason": "weakened",
        })
        self.assertEqual(c_den, 200)

        # Submit v2 then v3 for the same target -> both stay immutable pending, denied stays denied
        _, r2 = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "question.modify",
            "target_path": "questions/01.md", "prev_sha256": "p0",
            "target_sha256": norm_content_sha256(q_v2), "target_content": q_v2,
        })
        _, r3 = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "question.modify",
            "target_path": "questions/01.md", "prev_sha256": "p0",
            "target_sha256": norm_content_sha256(q_v3), "target_content": q_v3,
        })
        _, pending = _http(self.url + "/api/pending", headers=hdr_a)
        self.assertEqual({x["id"] for x in pending["requests"]}, {r2["id"], r3["id"]})

        _, r2_after = _http(self.url + f"/requests/{r2['id']}", headers=hdr_a)
        self.assertEqual(r2_after["status"], "pending")

        # Resubmitting denied hash still triggers rejected_duplicate
        _, r_dup = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "question.modify",
            "target_path": "questions/01.md", "prev_sha256": "p0",
            "target_sha256": norm_content_sha256(q_bad), "target_content": q_bad,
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

    def test_batch_rollback_and_empty_mode_and_suite_immutability(self) -> None:
        hdr_a = {"Authorization": f"Bearer {self.tok_a}"}
        _, r1 = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "gate.off",
            "target_path": "check_x.py", "prev_sha256": "on", "target_sha256": "off",
        })
        # Batch with valid single decision followed by invalid empty mode="" -> 400 and rolls back
        c_bad, _ = _http(self.url + "/api/decide-batch", method="POST", headers=hdr_a, body={
            "decisions": [
                {"req_id": r1["id"], "mode": "single"},
                {"req_id": r1["id"], "mode": ""},
            ],
        })
        self.assertEqual(c_bad, 400)
        self.assertEqual(_http(self.url + f"/requests/{r1['id']}", headers=hdr_a)[1]["status"], "pending")
        # Removed delegate_30m mode and /api/delegations endpoint return 400 / 404
        c_del_mode, _ = _http(self.url + "/api/decide", method="POST", headers=hdr_a, body={
            "req_id": r1["id"], "mode": "delegate_30m",
        })
        self.assertEqual(c_del_mode, 400)
        self.assertEqual(_http(self.url + "/api/delegations", headers=hdr_a)[0], 404)

        # Missing req_id rolls back prior valid decision
        c_404, _ = _http(self.url + "/api/decide-batch", method="POST", headers=hdr_a, body={
            "decisions": [
                {"req_id": r1["id"], "mode": "single"},
                {"req_id": "req-missing-999", "mode": "single"},
            ],
        })
        self.assertEqual(c_404, 404)
        self.assertEqual(_http(self.url + f"/requests/{r1['id']}", headers=hdr_a)[1]["status"], "pending")

        # key.rotate: pending requests are immutable until decided or withdrawn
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
        self.assertEqual(_http(self.url + f"/requests/{kr1['id']}", headers=hdr_a)[1]["status"], "pending")
        self.assertEqual(_http(self.url + f"/requests/{kr2a['id']}", headers=hdr_a)[1]["status"], "pending")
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
        hdr_b = {"Authorization": f"Bearer {self.tok_b}"}
        hdr_admin = {"X-Approver-Pass": "pw"}
        # Seed historical approved_delegated rows with delegation_id directly in SQLite
        del_id = "del-legacy-001"
        with self.store._tx() as c:
            for idx, (rid, status, tgt) in enumerate((
                ("req-leg-seed", "approved", "s_leg_seed"),
                ("req-leg-child", "approved_delegated", "s_leg_child"),
            )):
                rec = {
                    "id": f"rec-leg-{idx}",
                    "delegation_id": del_id,
                    "expires_at": 4_000_000_000,
                }
                c.execute(
                    """INSERT INTO requests(id, display_id, repo, agent_id, action, target_path,
                           prev_sha256, target_sha256, diff_summary, target_content, status,
                           decided_by, receipt_json, created_at, decided_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (rid, f"org/repo-a#{700 + idx}", "org/repo-a", "a",
                     "question.modify", f"questions/leg_{idx}.md", "p0", tgt, "", "",
                     status, "admin", json.dumps(rec), 1_900_000_000 + idx, 1_900_000_000 + idx),
                )

        _, r_rev = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "seal.core",
            "target_path": "zreflect/SEAL.json", "prev_sha256": "s0", "target_sha256": "s_rev",
        })
        self.assertEqual(_http(self.url + "/api/decide", method="POST", headers=hdr_a, body={
            "req_id": r_rev["id"], "mode": "single",
        })[0], 200)
        rev_rec_id = _http(self.url + f"/requests/{r_rev['id']}", headers=hdr_a)[1]["receipt"]["id"]

        _, r_keep = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "seal.core",
            "target_path": "zreflect/SEAL.json", "prev_sha256": "s0", "target_sha256": "s_keep",
        })
        self.assertEqual(_http(self.url + "/api/decide", method="POST", headers=hdr_a, body={
            "req_id": r_keep["id"], "mode": "single",
        })[0], 200)

        # Repo-scoped RBAC on /api/revoke: other repo 403, unknown id 403, own receipt id 200, admin legacy delegation 200
        self.assertEqual(_http(self.url + "/api/revoke", method="POST", headers=hdr_b, body={"id": rev_rec_id})[0], 403)
        self.assertEqual(_http(self.url + "/api/revoke", method="POST", headers=hdr_a, body={"id": "unknown-id"})[0], 403)
        self.assertEqual(_http(self.url + "/api/revoke", method="POST", headers=hdr_a, body={"id": rev_rec_id})[0], 200)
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
        sec_content = '{"secret": true}'
        _, req_a = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "seal.core",
            "target_path": "secrets.json", "prev_sha256": "p0",
            "target_sha256": norm_content_sha256(sec_content),
            "target_content": sec_content,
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

    def test_reconcile_endpoint_removed_returns_404(self) -> None:
        code, body = _http(self.url + "/requests/reconcile", method="POST", body={"repo": "org/repo-a", "items": []})
        self.assertEqual(code, 404)
        self.assertEqual(body["error"], "not_found")

    def test_32000_char_mismatched_target_content_rejected(self) -> None:
        fake_tc = "x" * 32000
        code, body = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "seal.core",
            "target_path": "reflect-local/settlers/q01.py",
            "prev_sha256": "NONE",
            "target_sha256": "0" * 64,
            "target_content": fake_tc,
        })
        self.assertEqual(code, 400)
        self.assertEqual(body["error"], "content_hash_mismatch")

    def test_target_content_utf8_byte_bound_no_silent_truncation(self) -> None:
        from approver.store import MAX_TARGET_CONTENT_BYTES

        hdr_a = {"Authorization": f"Bearer {self.tok_a}"}
        exact_tc = "a" * MAX_TARGET_CONTENT_BYTES
        code, body = _http(self.url + "/requests", method="POST", headers=hdr_a, body={
            "repo": "org/repo-a", "action": "seal.core",
            "target_path": "reflect-local/settlers/exact.py",
            "prev_sha256": "NONE",
            "target_sha256": norm_content_sha256(exact_tc),
            "target_content": exact_tc,
        })
        self.assertEqual(code, 201)
        self.assertEqual(body["target_content"], exact_tc)

        over_tc = "b" * (MAX_TARGET_CONTENT_BYTES + 1)
        code, body = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "seal.core",
            "target_path": "reflect-local/settlers/over.py",
            "prev_sha256": "NONE",
            "target_sha256": norm_content_sha256(over_tc),
            "target_content": over_tc,
        })
        self.assertEqual(code, 400)
        self.assertEqual(body["error"], "content_too_large")

        # Multi-byte UTF-8 boundary: 87381 CJK chars = 262143 bytes (ok), 87382 = 262146 bytes (rejected)
        cjk_ok = "中" * (MAX_TARGET_CONTENT_BYTES // 3)
        code, body = _http(self.url + "/requests", method="POST", headers=hdr_a, body={
            "repo": "org/repo-a", "action": "seal.core",
            "target_path": "reflect-local/settlers/cjk_ok.py",
            "prev_sha256": "NONE",
            "target_sha256": norm_content_sha256(cjk_ok),
            "target_content": cjk_ok,
        })
        self.assertEqual(code, 201)
        self.assertEqual(body["target_content"], cjk_ok)

        cjk_over = "中" * (MAX_TARGET_CONTENT_BYTES // 3 + 1)
        code, body = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "seal.core",
            "target_path": "reflect-local/settlers/cjk_over.py",
            "prev_sha256": "NONE",
            "target_sha256": norm_content_sha256(cjk_over),
            "target_content": cjk_over,
        })
        self.assertEqual(code, 400)
        self.assertEqual(body["error"], "content_too_large")

        with self.assertRaises(ValueError):
            self.store.submit_request({
                "repo": "org/repo-a", "action": "seal.core",
                "target_path": "reflect-local/settlers/direct_over.py",
                "prev_sha256": "NONE",
                "target_sha256": norm_content_sha256(over_tc),
                "target_content": over_tc,
            })

    def test_receipts_reports_pending_count_across_decisions_and_ttl(self) -> None:
        import time

        from approver.store import PENDING_TTL_SEC

        hdr_a = {"Authorization": f"Bearer {self.tok_a}"}
        _, r1 = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "gate.off",
            "target_path": "knobs.json", "prev_sha256": "p0", "target_sha256": "p1",
        })
        _, r2 = _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-a", "action": "gate.off",
            "target_path": "check_ab.py", "prev_sha256": "on", "target_sha256": "off",
        })
        _http(self.url + "/requests", method="POST", body={
            "repo": "org/repo-b", "action": "gate.off",
            "target_path": "knobs.json", "prev_sha256": "p0", "target_sha256": "p2",
        })
        c0, rec0 = _http(self.url + "/receipts?repo=org/repo-a")
        self.assertEqual((c0, rec0["pending_count"]), (200, 2))
        self.assertEqual(_http(self.url + "/receipts?repo=org/repo-b")[1]["pending_count"], 1)

        self.assertEqual(_http(self.url + "/api/decide", method="POST", headers=hdr_a,
                               body={"req_id": r1["id"], "mode": "single"})[0], 200)
        self.assertEqual(_http(self.url + "/api/withdraw", method="POST", headers=hdr_a,
                               body={"req_id": r2["id"], "reason": "skip"})[0], 200)
        # Expired pending row must not count toward pending_count
        with self.store._tx() as c:
            c.execute(
                """INSERT INTO requests(id, display_id, repo, agent_id, action, target_path,
                       prev_sha256, target_sha256, diff_summary, target_content, status,
                       created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("req-ttl-old", "org/repo-a#999", "org/repo-a", "a", "gate.off",
                 "old.py", "on", "off", "", "", "pending", int(time.time()) - PENDING_TTL_SEC - 10),
            )
        c1, rec1 = _http(self.url + "/receipts?repo=org/repo-a")
        self.assertEqual((c1, rec1["pending_count"], len(rec1["receipts"])), (200, 0, 1))


if __name__ == "__main__":
    unittest.main()
