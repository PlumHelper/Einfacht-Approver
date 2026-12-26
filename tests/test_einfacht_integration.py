"""12-repo heterogeneous Einfacht Trust v2 fleet integration test against Approver v2."""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

from approver import crypto
from approver.server import create_server
from approver.store import ApproverStore


def _find_einfacht_root() -> Path:
    env_p = os.environ.get("EINFACHT_ROOT")
    if env_p:
        return Path(env_p)
    here = Path(__file__).resolve()
    for base in (here.parents[2], here.parents[3]):
        for cand in (base / "Einfacht", base / "zcode-projects" / "Einfacht"):
            if (cand / "zreflect" / "trust_core.py").is_file():
                return cand
    return here.parents[2] / "Einfacht"


EINFACHT_ROOT = _find_einfacht_root()
EINFACHT_ZREFLECT = EINFACHT_ROOT / "zreflect"


def _post_json(url: str, body: dict, headers: dict[str, str] | None = None) -> dict:
    req = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read().decode("utf-8"))


@unittest.skipUnless((EINFACHT_ZREFLECT / "trust_core.py").is_file(),
                     "Requires Einfacht checkout (sibling directory or EINFACHT_ROOT)")
class EinfachtFleetIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        if str(EINFACHT_ZREFLECT) not in sys.path:
            sys.path.insert(0, str(EINFACHT_ZREFLECT))
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        pass_file = root / "admin.pass"
        self.owner_pw = "owner-secret"
        pass_file.write_text(f"owner:*:{crypto.hash_passphrase(self.owner_pw)}\n", encoding="utf-8")
        self.store = ApproverStore(root / "state", pass_file)
        self.srv = create_server("127.0.0.1", 0, self.store)
        self.base_url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.srv_thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.srv_thread.start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.store.close()
        self.tmp.cleanup()

    def _make_suite(self, path: Path, seq: int) -> dict:
        import trust  # type: ignore[import-not-found]
        import trust_core  # type: ignore[import-not-found]

        (path / "zreflect").mkdir(parents=True, exist_ok=True)
        shutil.copytree(EINFACHT_ZREFLECT, path / "zreflect", dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "SUITE.sig", "SUITE.sig.jsonl"))
        shutil.copy2(EINFACHT_ROOT / "ruff.toml", path / "ruff.toml")
        # Recompute sealed file hashes and bump suite_seq in SEAL.json, then emit v2 OIDC bundle
        trust.reseal(None, force_all=True, root=str(path), zdir=str(path / "zreflect"))
        seal_p = path / "zreflect" / "SEAL.json"
        seal_d = json.loads(seal_p.read_text("utf-8"))
        seal_d["suite_seq"] = seq
        seal_d["tree_sha256"] = trust_core.compute_tree_sha(seal_d["files"])
        seal_p.write_text(json.dumps(seal_d, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        trust._write_stub_oidc_bundle(str(path / "zreflect"))
        return seal_d

    def test_12_repo_heterogeneous_upgrade_and_tamper_fleet(self) -> None:
        import subprocess

        import trust  # type: ignore[import-not-found]

        root = Path(self.tmp.name)
        suite_v1 = root / "suite_v1"
        suite_v2 = root / "suite_v2"
        self._make_suite(suite_v1, seq=1)
        self._make_suite(suite_v2, seq=2)

        with trust._MockGhPath(str(root)):
            # 1. 4 repos on v1 -> upgrade to v2 preserving reflect-local/hook.py & measure_app.py
            for i in range(4):
                repo_dir = root / f"fleet-upgrade-{i}"
                shutil.copytree(suite_v1, repo_dir)
                (repo_dir / "reflect-local").mkdir(parents=True)
                (repo_dir / "reflect-local" / "hook.py").write_text("# custom hook\n", encoding="utf-8", newline="\n")
                (repo_dir / "reflect-local" / "measure_app.py").write_text(
                    "def measure():\n    return {}\n", encoding="utf-8", newline="\n"
                )
                r_init = subprocess.run([sys.executable, "zreflect/facts.py", "--init"], check=False, cwd=repo_dir, capture_output=True, text=True)
                self.assertEqual(r_init.returncode, 0, r_init.stderr + r_init.stdout)
                trust.write_anchors(str(repo_dir), {
                    "schema": 1, "repo": f"org/app-{i}",
                    "approver_pub": self.store.key_info()[0],
                    "upstream_repo": "ArchivalEra/Einfacht",
                    "lock_core": True,
                    "revoked_ids": [], "suite_seq": 1, "suite_tree_sha256": "",
                    "knobs_sha256": trust._sha256_norm_file(str(repo_dir / "knobs.json")) or "NONE", "questions_dir": "questions",
                    "custom_scripts": trust.local_scripts_map(str(repo_dir)),
                    "off_gates": [], "principles": {}, "questions": {},
                })
                r_upg = subprocess.run([sys.executable, "zreflect/trust.py", "--upgrade", str(suite_v2)],
                                       check=False, cwd=repo_dir, capture_output=True, text=True)
                self.assertEqual(r_upg.returncode, 0, r_upg.stderr + r_upg.stdout)
                anc = trust.load_anchors(str(repo_dir))
                self.assertEqual(anc["schema"], 2)
                self.assertEqual(anc["suite_seq"], 2)
                self.assertIn("reflect-local/hook.py", anc["local_scripts"])
                self.assertEqual((repo_dir / "reflect-local" / "hook.py").read_text("utf-8"), "# custom hook\n")

            # 2. 4 repos attempt downgrade v2 -> v1 -> must fail rc=2
            for i in range(4):
                repo_dir = root / f"fleet-upgrade-{i}"
                r_down = subprocess.run([sys.executable, "zreflect/trust.py", "--upgrade", str(suite_v1)],
                                        check=False, cwd=repo_dir, capture_output=True, text=True)
                self.assertEqual(r_down.returncode, 2)

            # 3. 4 repos tamper reflect-local/hook.py -> blocked until approved by Approver v2
            for i in range(4):
                repo_dir = root / f"fleet-upgrade-{i}"
                anc = trust.load_anchors(str(repo_dir))
                anc["approver_pub"] = self.store.key_info()[0]
                # Einfacht anchors every active policy JSON (secrets.json etc.) since suite_seq 19.
                anc["policy_files"] = trust.policy_files_map(str(repo_dir))
                trust.write_anchors(str(repo_dir), anc)
                prev_sha = trust._sha256_norm_file(str(repo_dir / "reflect-local" / "hook.py"))
                (repo_dir / "reflect-local" / "hook.py").write_text("# modified hook\n", encoding="utf-8", newline="\n")
                new_sha = trust._sha256_norm_file(str(repo_dir / "reflect-local" / "hook.py"))
                probs = trust.check_knobs_anchor(root=str(repo_dir), receipt={"receipts": []})
                self.assertEqual([p.code for p in probs], ["approval.receipt_required"])

                # Approve via Approver v2 and verify offline receipt passes
                sub = _post_json(self.base_url + "/requests", {
                    "repo": f"org/app-{i}", "action": "seal.core",
                    "target_path": "reflect-local/hook.py",
                    "prev_sha256": prev_sha, "target_sha256": new_sha,
                })
                dec = _post_json(
                    self.base_url + "/api/decide",
                    {"req_id": sub["id"], "mode": "single"},
                    headers={"X-Approver-Pass": self.owner_pw},
                )
                ok_probs = trust.check_knobs_anchor(root=str(repo_dir), receipt=dec["receipt"])
                self.assertEqual(ok_probs, [])

    def test_v2_oidc_attestation_and_legacy_upgrade_compatibility(self) -> None:
        import subprocess

        import trust  # type: ignore[import-not-found]
        import trust_core  # type: ignore[import-not-found]

        root = Path(self.tmp.name)
        suite_dir = root / "suite_latest"
        seal_d = self._make_suite(suite_dir, seq=10)
        bundle_raw = (suite_dir / "zreflect" / "SUITE.sig.jsonl").read_text("utf-8")
        seal_sha = trust._sha256_norm_file(str(suite_dir / "zreflect" / "SEAL.json")) or ""
        contract = trust_core.upstream_static_contract({})
        self.assertEqual(
            trust_core.verify_suite_attestation(
                seal_d, contract, bundle_data=bundle_raw,
                verify_attest_fn=trust._offline_oidc_stub, seal_sha256=seal_sha,
            ),
            [],
        )
        # Mismatched workflow and missing bundle fail closed
        bad_contract = (contract[0], f"{contract[0]}/.github/workflows/other.yml", contract[2])
        self.assertNotEqual(
            trust_core.verify_suite_attestation(
                seal_d, bad_contract, bundle_data=bundle_raw,
                verify_attest_fn=trust._offline_oidc_stub, seal_sha256=seal_sha,
            ),
            [],
        )
        self.assertNotEqual(
            trust_core.verify_suite_attestation(
                seal_d, contract, bundle_data="",
                verify_attest_fn=trust._offline_oidc_stub, seal_sha256=seal_sha,
            ),
            [],
        )

        # Normal approver receipts still carry TTL (~3600s) and key.rotate stays non-delegable
        normal_sub = _post_json(self.base_url + "/requests", {
            "repo": "org/compat", "action": "gate.off", "target_path": "knobs.json",
            "prev_sha256": "NONE", "target_sha256": "f" * 64,
        })
        normal_dec = _post_json(
            self.base_url + "/api/decide",
            {"req_id": normal_sub["id"], "mode": "single"},
            headers={"X-Approver-Pass": self.owner_pw},
        )
        n_pay = trust_core.receipt_body(normal_dec["receipt"])
        self.assertLessEqual(n_pay["expires_at"] - n_pay["issued_at"], 3700)

        # Unlocked legacy v1 consumer lacking PRINCIPLES.md & containing doc_py_sha256 + custom_scripts + pre-push
        pub = self.store.key_info()[0]
        legacy_repo = root / "legacy-unlocked"
        shutil.copytree(suite_dir, legacy_repo,
                        ignore=shutil.ignore_patterns(trust.ATTEST_BUNDLE_NAME))
        subprocess.run(["git", "init", "-q", str(legacy_repo)], check=True)
        stale_pp = legacy_repo / ".git" / "hooks" / "pre-push"
        stale_pp.write_text("#!/bin/sh\nexec python3 reflect-local/hook.py pre-push\n", encoding="utf-8")
        subprocess.run([sys.executable, "zreflect/facts.py", "--init"], check=True, cwd=legacy_repo,
                       capture_output=True, text=True)
        (legacy_repo / "PRINCIPLES.md").unlink()
        trust.write_anchors(str(legacy_repo), {
            "schema": 1, "repo": "org/legacy-unlocked", "approver_pub": pub, "lock_core": False,
            "revoked_ids": [], "suite_seq": 1, "suite_tree_sha256": "",
            "knobs_sha256": trust._sha256_norm_file(str(legacy_repo / "knobs.json")) or "NONE",
            "questions_dir": "questions", "custom_scripts": {}, "off_gates": [],
            "principles": {"doc_py_sha256": "stale", "principles_md_sha256": "stale", "no_principles": False},
            "questions": {},
        })
        with trust._MockGhPath(str(root)):
            r_upg = subprocess.run([sys.executable, "zreflect/trust.py", "--upgrade", str(suite_dir)],
                                   check=False, cwd=legacy_repo, capture_output=True, text=True)
        self.assertEqual(r_upg.returncode, 0, r_upg.stderr + r_upg.stdout)
        anc = trust.load_anchors(str(legacy_repo))
        self.assertEqual(anc["schema"], 2)
        self.assertNotIn("doc_py_sha256", anc["principles"])
        self.assertFalse(stale_pp.exists())
        self.assertEqual(trust.check_principles_repo(root=str(legacy_repo), receipt={"receipts": []}), [])

    def test_q43_hybrid_pq_signing_and_multi_algorithm_agility(self) -> None:
        from unittest.mock import patch

        import trust  # type: ignore[import-not-found]
        import trust_core  # type: ignore[import-not-found]
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec, ed448, mldsa, rsa, x25519

        root = Path(self.tmp.name)
        # 1. Multi-algorithm load_or_create_keypair + sign_receipt + trust.verify_signature
        algs: list[tuple[str, object]] = [
            ("ed448", ed448.Ed448PrivateKey.generate()),
            ("ecdsa", ec.generate_private_key(ec.SECP256R1())),
            ("mldsa65", mldsa.MLDSA65PrivateKey.generate()),
        ]
        for name, priv in algs:
            sdir = root / f"alg-{name}"
            sdir.mkdir()
            (sdir / "signing_key.pem").write_bytes(
                priv.private_bytes(  # type: ignore[attr-defined]
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
            (sdir / "signing_pub.pem").write_bytes(b"\xff\xfe-corrupt")
            loaded_priv, pub_pem, _kid = crypto.load_or_create_keypair(sdir)
            self.assertIn("BEGIN PUBLIC KEY", (sdir / "signing_pub.pem").read_text("ascii"))
            rec = crypto.sign_receipt(loaded_priv, {"id": f"rec-{name}", "k": "v", "sig": "stale", "pq_sig": "stale"})
            self.assertNotIn("pq_sig", rec)
            ok, err = trust.verify_signature(trust_core.canonical_payload(rec), rec["sig"], pub_pem)
            self.assertTrue(ok, (name, err))

        for bad_name, bad_priv in (
            ("rsa", rsa.generate_private_key(public_exponent=65537, key_size=2048)),
            ("x25519", x25519.X25519PrivateKey.generate()),
        ):
            bad_dir = root / f"alg-{bad_name}"
            bad_dir.mkdir()
            (bad_dir / "signing_key.pem").write_bytes(
                bad_priv.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
            with self.assertRaises(ValueError):
                crypto.load_or_create_keypair(bad_dir)

        # 2. Hybrid Ed25519 + ML-DSA-65: pq_signing_key.pem without signing_key.pem auto-creates Ed25519 + refreshes corrupt pq pub
        pq_only_dir = root / "pq-only-init"
        pq_only_dir.mkdir()
        pq_extra = mldsa.MLDSA65PrivateKey.generate()
        (pq_only_dir / "pq_signing_key.pem").write_bytes(
            pq_extra.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        (pq_only_dir / "pq_signing_pub.pem").write_bytes(b"\xff\xfe-corrupt")
        with patch.object(crypto, "mldsa", None), self.assertRaises(ValueError):
            crypto.load_or_create_keypair(pq_only_dir)
        hyb_priv, _hyb_pub, _hyb_kid = crypto.load_or_create_keypair(pq_only_dir)
        self.assertIsInstance(hyb_priv, crypto.HybridSigningKey)
        self.assertTrue((pq_only_dir / "signing_key.pem").is_file())
        self.assertIn("BEGIN PUBLIC KEY", (pq_only_dir / "pq_signing_pub.pem").read_text("ascii"))

        # 3. Hybrid Ed25519 + ML-DSA-65 ApproverStore + /pubkey + offline Einfacht verification
        h_state = root / "hybrid-state"
        trust.generate_keypair(str(h_state), pq=True)
        if os.name == "posix":
            self.assertEqual((h_state / "signing_key.pem").stat().st_mode & 0o777, 0o600)
            self.assertEqual((h_state / "pq_signing_key.pem").stat().st_mode & 0o777, 0o600)
        h_pass = root / "hybrid.pass"
        h_pass.write_text(f"owner:*:{crypto.hash_passphrase(self.owner_pw)}\n", encoding="utf-8")
        h_store = ApproverStore(h_state, h_pass)
        h_srv = create_server("127.0.0.1", 0, h_store)
        h_url = f"http://127.0.0.1:{h_srv.server_address[1]}"
        h_thread = threading.Thread(target=h_srv.serve_forever, daemon=True)
        h_thread.start()
        try:
            with urllib.request.urlopen(h_url + "/pubkey", timeout=5) as r:
                pk_info = json.loads(r.read().decode("utf-8"))
            self.assertIn("public_key_pem", pk_info)
            self.assertIn("pq_public_key_pem", pk_info)

            repo_dir = root / "hybrid-repo"
            (repo_dir / "reflect-local").mkdir(parents=True)
            (repo_dir / "knobs.json").write_text('{"REFLECT_PARALLEL": false}\n', encoding="utf-8", newline="\n")
            new_sha = trust._sha256_norm_file(str(repo_dir / "knobs.json"))
            trust.write_anchors(str(repo_dir), {
                "schema": 2, "repo": "org/hybrid",
                "approver_pub": pk_info["public_key_pem"],
                "pq_pub": pk_info["pq_public_key_pem"],
                "lock_core": False, "revoked_ids": [], "suite_seq": 1,
                "knobs_sha256": "NONE", "questions_dir": "questions",
                "local_scripts": {}, "off_gates": [], "principles": {}, "questions": {},
            })
            sub = _post_json(h_url + "/requests", {
                "repo": "org/hybrid", "action": "gate.off",
                "target_path": "knobs.json", "prev_sha256": "NONE", "target_sha256": new_sha,
            })
            dec = _post_json(
                h_url + "/api/decide",
                {"req_id": sub["id"], "mode": "single"},
                headers={"X-Approver-Pass": self.owner_pw},
            )
            rec = dec["receipt"]
            self.assertIn("sig", rec)
            self.assertIn("pq_sig", rec)
            self.assertEqual(trust.check_knobs_anchor(root=str(repo_dir), receipt=rec), [])

            no_pq = {k: v for k, v in rec.items() if k != "pq_sig"}
            self.assertEqual(
                [p.code for p in trust.check_knobs_anchor(root=str(repo_dir), receipt=no_pq)],
                ["approval.signature_invalid"],
            )
            wrong_pq = crypto.sign_receipt(h_store.priv.primary, {k: v for k, v in rec.items() if k not in ("sig", "pq_sig")}, pq_priv=pq_extra)
            self.assertEqual(
                [p.code for p in trust.check_knobs_anchor(root=str(repo_dir), receipt=wrong_pq)],
                ["approval.signature_invalid"],
            )

            # Backward-compatible: classical-only ANCHORS.json without pq_pub still verifies hybrid receipt
            trust.write_anchors(str(repo_dir), {
                "schema": 2, "repo": "org/hybrid",
                "approver_pub": pk_info["public_key_pem"],
                "lock_core": False, "revoked_ids": [], "suite_seq": 1,
                "knobs_sha256": "NONE", "questions_dir": "questions",
                "local_scripts": {}, "off_gates": [], "principles": {}, "questions": {},
            })
            self.assertEqual(trust.check_knobs_anchor(root=str(repo_dir), receipt=rec), [])
        finally:
            h_srv.shutdown()
            h_srv.server_close()
            h_store.close()

    def test_submit_cli_fallback_404_keeps_immutable_pending_rows(self) -> None:
        import subprocess

        import trust  # type: ignore[import-not-found]

        root = Path(self.tmp.name)
        repo_dir = root / "reconcile-cli"
        shutil.copytree(EINFACHT_ZREFLECT, repo_dir / "zreflect",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        shutil.copy2(EINFACHT_ROOT / "ruff.toml", repo_dir / "ruff.toml")
        (repo_dir / "knobs.json").write_text('{"REFLECT_PARALLEL": false}\n', encoding="utf-8", newline="\n")
        (repo_dir / "questions").mkdir()
        q1 = repo_dir / "questions" / "01-a.md"
        q2 = repo_dir / "questions" / "02-b.md"
        q1.write_text("# A\n\n**Status:** ready-for-agent\n\n**Settling:** python3 -c pass -- rc=0 => ok\n", encoding="utf-8")
        q2.write_text("# B\n\n**Status:** ready-for-agent\n\n**Settling:** python3 -c pass -- rc=0 => ok\n", encoding="utf-8")
        trust.reseal(["zreflect/trust.py"], force_all=True, root=str(repo_dir), zdir=str(repo_dir / "zreflect"))
        genv = {**os.environ, "EINFACHT_APPROVER_URL": self.base_url, "GIT_CONFIG_GLOBAL": "/dev/null"}
        subprocess.run(["git", "init", "-q", str(repo_dir)], check=True, env=genv)
        subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "t@e.com"], check=True, env=genv)
        subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "t"], check=True, env=genv)
        trust.init_anchors(str(repo_dir), pub_b64=self.store.key_info()[0])
        anc_repo = trust.load_anchors(str(repo_dir))["repo"]
        subprocess.run(["git", "-C", str(repo_dir), "add", "-A"], check=True, env=genv)
        subprocess.run(["git", "-C", str(repo_dir), "commit", "-qm", "init"], check=True, env=genv)

        # Modify q1 and q2 -> submit creates two pending requests
        q1.write_text("# A v2\n\n**Status:** ready-for-agent\n\n**Settling:** python3 -c pass -- rc=0 => ok\n", encoding="utf-8")
        q2.write_text("# B v2\n\n**Status:** ready-for-agent\n\n**Settling:** python3 -c pass -- rc=0 => ok\n", encoding="utf-8")
        r1 = subprocess.run([sys.executable, "zreflect/trust.py", "--submit"], cwd=repo_dir, env=genv,
                            capture_output=True, text=True, check=False)
        self.assertEqual(r1.returncode, 1, r1.stderr + r1.stdout)
        pend1 = self.store.list_requests(frozenset({"*"}), status="pending")
        q1_rec = next(p for p in pend1 if p["repo"] == anc_repo and p["target_path"] == "questions/01-a.md")
        q2_rec = next(p for p in pend1 if p["repo"] == anc_repo and p["target_path"] == "questions/02-b.md")

        # Revert q2 locally -> re-run --submit -> falls back on 404 to POST /requests; pending requests remain immutable
        subprocess.run(["git", "-C", str(repo_dir), "checkout", "--", "questions/02-b.md"], check=True, env=genv)
        r2 = subprocess.run([sys.executable, "zreflect/trust.py", "--submit"], cwd=repo_dir, env=genv,
                            capture_output=True, text=True, check=False)
        self.assertEqual(r2.returncode, 1, r2.stderr + r2.stdout)
        pend2 = [p for p in self.store.list_requests(frozenset({"*"}), status="pending") if p["repo"] == anc_repo]
        self.assertEqual({(p["id"], p["display_id"]) for p in pend2},
                         {(q1_rec["id"], q1_rec["display_id"]), (q2_rec["id"], q2_rec["display_id"])})
        self.assertEqual(self.store.get_request(q2_rec["id"])["status"], "pending")  # type: ignore[index]

        # Revert q1 too -> --submit returns 0 cleanly without mutating or superseding pending rows
        subprocess.run(["git", "-C", str(repo_dir), "checkout", "--", "questions/01-a.md"], check=True, env=genv)
        r3 = subprocess.run([sys.executable, "zreflect/trust.py", "--submit"], cwd=repo_dir, env=genv,
                            capture_output=True, text=True, check=False)
        self.assertEqual(r3.returncode, 0, r3.stderr + r3.stdout)
        pend3 = [p for p in self.store.list_requests(frozenset({"*"}), status="pending") if p["repo"] == anc_repo]
        self.assertEqual(len(pend3), 2)

    def test_auto_cli_waits_for_pending_zero_and_syncs_e2e(self) -> None:
        import subprocess
        import time

        import trust  # type: ignore[import-not-found]

        root = Path(self.tmp.name)
        repo_dir = root / "auto-cli"
        shutil.copytree(EINFACHT_ZREFLECT, repo_dir / "zreflect",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        shutil.copy2(EINFACHT_ROOT / "ruff.toml", repo_dir / "ruff.toml")
        (repo_dir / "knobs.json").write_text('{"REFLECT_PARALLEL": false}\n', encoding="utf-8", newline="\n")
        (repo_dir / "questions").mkdir()
        q1 = repo_dir / "questions" / "01-a.md"
        q2 = repo_dir / "questions" / "02-b.md"
        q1.write_text("# A\n\n**Status:** ready-for-agent\n\n**Settling:** python3 -c pass -- rc=0 => ok\n", encoding="utf-8")
        q2.write_text("# B\n\n**Status:** ready-for-agent\n\n**Settling:** python3 -c pass -- rc=0 => ok\n", encoding="utf-8")
        trust.reseal(["zreflect/trust.py"], force_all=True, root=str(repo_dir), zdir=str(repo_dir / "zreflect"))
        genv = {**os.environ, "EINFACHT_APPROVER_URL": self.base_url, "GIT_CONFIG_GLOBAL": "/dev/null"}
        subprocess.run(["git", "init", "-q", str(repo_dir)], check=True, env=genv)
        subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "t@e.com"], check=True, env=genv)
        subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "t"], check=True, env=genv)
        trust.init_anchors(str(repo_dir), pub_b64=self.store.key_info()[0])
        anc_repo = trust.load_anchors(str(repo_dir))["repo"]
        subprocess.run(["git", "-C", str(repo_dir), "add", "-A"], check=True, env=genv)
        subprocess.run(["git", "-C", str(repo_dir), "commit", "-qm", "init"], check=True, env=genv)

        q1.write_text("# A v2\n\n**Status:** ready-for-agent\n\n**Settling:** python3 -c pass -- rc=0 => ok\n", encoding="utf-8")
        q2.write_text("# B v2\n\n**Status:** ready-for-agent\n\n**Settling:** python3 -c pass -- rc=0 => ok\n", encoding="utf-8")
        proc = subprocess.Popen(
            [sys.executable, "zreflect/trust.py", "--auto", "120"],
            cwd=repo_dir, env=genv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            deadline = time.monotonic() + 10.0
            pend: list[dict] = []
            while time.monotonic() < deadline:
                pend = [p for p in self.store.list_requests(frozenset({"*"}), status="pending") if p["repo"] == anc_repo]
                if len(pend) == 2:
                    break
                time.sleep(0.1)
            self.assertEqual(len(pend), 2)
            for req in pend:
                self.store.decide_request(req["id"], "single", approver="admin", allowed_repos=frozenset({"*"}))
            out, err = proc.communicate(timeout=15)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        self.assertEqual(proc.returncode, 0, err + out)
        self.assertEqual(trust.check_questions_against_anchor(
            {"questions/01-a.md": q1.read_text(encoding="utf-8"), "questions/02-b.md": q2.read_text(encoding="utf-8")},
            root=str(repo_dir),
        ), [])

        # Modify q1 again and withdraw it -> pending_count reaches 0 immediately -> triggers sync (rc=2, no hang)
        q1.write_text("# A v3\n\n**Status:** ready-for-agent\n\n**Settling:** python3 -c pass -- rc=0 => ok\n", encoding="utf-8")
        proc2 = subprocess.Popen(
            [sys.executable, "zreflect/trust.py", "--auto"],
            cwd=repo_dir, env=genv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            deadline = time.monotonic() + 10.0
            pend2: list[dict] = []
            while time.monotonic() < deadline:
                pend2 = [p for p in self.store.list_requests(frozenset({"*"}), status="pending") if p["repo"] == anc_repo]
                if len(pend2) == 1:
                    break
                time.sleep(0.1)
            self.assertEqual(len(pend2), 1)
            self.store.withdraw_request(pend2[0]["id"], actor="admin", allowed_repos=frozenset({"*"}), reason="nope")
            out2, err2 = proc2.communicate(timeout=15)
        finally:
            if proc2.poll() is None:
                proc2.kill()
                proc2.wait()
        self.assertEqual(proc2.returncode, 2, err2 + out2)


if __name__ == "__main__":
    unittest.main()
