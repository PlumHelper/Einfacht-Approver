"""12-repo heterogeneous Einfacht Trust v2 fleet integration test against Approver v2."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from unittest.mock import patch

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


def _fake_gh_entry(
    *,
    repo: str,
    wf: str,
    ref: str,
    digest: str,
    runner: str = "github-hosted",
    ptype: str = "https://slsa.dev/provenance/v1",
) -> dict:
    return {
        "verificationResult": {
            "signature": {
                "certificate": {
                    "RunnerEnvironment": runner,
                    "SourceRepository": repo,
                    "SourceRepositoryRef": ref,
                    "BuildSignerURI": f"https://github.com/{wf}@{ref}",
                },
            },
            "statement": {
                "predicateType": ptype,
                "subject": [{"name": "zreflect/SEAL.json", "digest": {"sha256": digest}}],
            },
        },
    }


def _copy_suite_scaffold(dst: Path) -> None:
    (dst / "zreflect").mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        EINFACHT_ZREFLECT,
        dst / "zreflect",
        dirs_exist_ok=True,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    (dst / "reflect-local").mkdir(parents=True, exist_ok=True)
    shutil.copy2(EINFACHT_ROOT / "reflect-local" / "ruff.toml", dst / "reflect-local" / "ruff.toml")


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

    def _make_suite(self, path: Path, *, doc_suffix: str = "") -> dict:
        import trust  # type: ignore[import-not-found]

        _copy_suite_scaffold(path)
        if doc_suffix:
            doc_p = path / "zreflect" / "doc.py"
            doc_p.write_text(doc_p.read_text("utf-8") + doc_suffix, encoding="utf-8", newline="\n")
        trust.reseal(None, force_all=True, root=str(path), zdir=str(path / "zreflect"))
        seal_p = path / "zreflect" / "SEAL.json"
        return json.loads(seal_p.read_text("utf-8"))

    def _init_fleet_repo(self, repo_dir: Path, suite_dir: Path, repo_name: str, *, with_git: bool = False) -> None:
        import trust  # type: ignore[import-not-found]

        shutil.copytree(suite_dir, repo_dir)
        (repo_dir / "reflect-local" / "hook.py").write_text("# custom hook\n", encoding="utf-8", newline="\n")
        (repo_dir / "reflect-local" / "measure_app.py").write_text(
            "def measure():\n    return {}\n", encoding="utf-8", newline="\n"
        )
        (repo_dir / "knobs.json").write_text(
            '{"REFLECT_RUFF": "reflect-local/ruff.toml"}\n', encoding="utf-8", newline="\n"
        )
        r_init = subprocess.run([sys.executable, "zreflect/facts.py", "--init"], check=False, cwd=repo_dir, capture_output=True, text=True)
        self.assertEqual(r_init.returncode, 0, r_init.stderr + r_init.stdout)
        trust.write_anchors(str(repo_dir), {
            "schema": 2, "repo": repo_name,
            "approver_pub": self.store.key_info()[0],
            "revoked_ids": [],
            "suite_tree_sha256": json.loads((repo_dir / "zreflect" / "SEAL.json").read_text("utf-8"))["tree_sha256"],
            "knobs_sha256": trust._sha256_norm_file(str(repo_dir / "knobs.json")) or "NONE",
            "local_scripts": trust.local_scripts_map(str(repo_dir)),
            "policy_files": trust.policy_files_map(str(repo_dir)),
            "questions": {},
        })
        if with_git:
            genv = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null"}
            subprocess.run(["git", "init", "-q", str(repo_dir)], check=True, env=genv)
            subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "t@e.com"], check=True, env=genv)
            subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "t"], check=True, env=genv)
            subprocess.run(["git", "-C", str(repo_dir), "add", "-A"], check=True, env=genv)
            subprocess.run(["git", "-C", str(repo_dir), "commit", "-qm", "init"], check=True, env=genv)

    def _approve_file_edit(self, repo_name: str, target_path: str, prev_sha: str, new_sha: str, target_content: str = "") -> dict:
        payload = {
            "repo": repo_name, "action": "file.edit",
            "target_path": target_path,
            "prev_sha256": prev_sha, "target_sha256": new_sha,
        }
        if target_content:
            payload["target_content"] = target_content
        sub = _post_json(self.base_url + "/requests", payload)
        dec = _post_json(
            self.base_url + "/api/decide",
            {"req_id": sub["id"], "mode": "single"},
            headers={"X-Approver-Pass": self.owner_pw},
        )
        return dec["receipt"]

    def test_12_repo_heterogeneous_replace_and_tamper_fleet(self) -> None:
        import trust  # type: ignore[import-not-found]

        root = Path(self.tmp.name)
        suite_v1 = root / "suite_v1"
        suite_v2 = root / "suite_v2"
        seal_v1 = self._make_suite(suite_v1)
        seal_v2 = self._make_suite(suite_v2, doc_suffix="\n# v2 marker\n")
        self.assertNotEqual(seal_v1["tree_sha256"], seal_v2["tree_sha256"])

        # 1. 4 repos replace zreflect/ directly (preserving reflect-local/*) -> blocked until SEAL.json approved
        for i in range(4):
            repo_dir = root / f"fleet-replace-{i}"
            repo_name = f"org/app-{i}"
            self._init_fleet_repo(repo_dir, suite_v1, repo_name, with_git=True)
            prev_seal_sha = trust._sha256_norm_file(str(repo_dir / "zreflect" / "SEAL.json")) or ""
            shutil.rmtree(repo_dir / "zreflect")
            shutil.copytree(suite_v2 / "zreflect", repo_dir / "zreflect")
            new_seal_text = (repo_dir / "zreflect" / "SEAL.json").read_text("utf-8")
            new_seal_sha = trust._sha256_norm_file(str(repo_dir / "zreflect" / "SEAL.json")) or ""
            probs = trust.verify_problems(root=str(repo_dir), zdir=str(repo_dir / "zreflect"), receipt={"receipts": []})
            self.assertEqual([p.code for p in probs], ["approval.receipt_required"])
            rec = self._approve_file_edit(repo_name, "zreflect/SEAL.json", prev_seal_sha, new_seal_sha, new_seal_text)
            self.assertEqual(trust.verify_problems(root=str(repo_dir), zdir=str(repo_dir / "zreflect"), receipt=rec), [])
            self.assertEqual((repo_dir / "reflect-local" / "hook.py").read_text("utf-8"), "# custom hook\n")

        # 2. 4 repos tamper zreflect/doc.py without reseal -> fail closed even with a valid v2 receipt
        for i in range(4):
            repo_dir = root / f"fleet-tamper-core-{i}"
            repo_name = f"org/core-{i}"
            self._init_fleet_repo(repo_dir, suite_v1, repo_name, with_git=False)
            doc_p = repo_dir / "zreflect" / "doc.py"
            doc_p.write_text(doc_p.read_text("utf-8") + "\n# tampered\n", encoding="utf-8", newline="\n")
            rec = self._approve_file_edit(repo_name, "zreflect/SEAL.json", seal_v1["tree_sha256"], seal_v2["tree_sha256"])
            probs = trust.verify_problems(root=str(repo_dir), zdir=str(repo_dir / "zreflect"), receipt=rec)
            self.assertNotEqual(probs, [])

        # 3. 4 repos tamper reflect-local/hook.py -> blocked until approved by Approver v2
        for i in range(4):
            repo_dir = root / f"fleet-tamper-local-{i}"
            repo_name = f"org/local-{i}"
            self._init_fleet_repo(repo_dir, suite_v1, repo_name, with_git=False)
            prev_sha = trust._sha256_norm_file(str(repo_dir / "reflect-local" / "hook.py")) or ""
            (repo_dir / "reflect-local" / "hook.py").write_text("# modified hook\n", encoding="utf-8", newline="\n")
            new_sha = trust._sha256_norm_file(str(repo_dir / "reflect-local" / "hook.py")) or ""
            probs = trust.check_knobs_anchor(root=str(repo_dir), receipt={"receipts": []})
            self.assertEqual([p.code for p in probs], ["approval.receipt_required"])
            rec = self._approve_file_edit(repo_name, "reflect-local/hook.py", prev_sha, new_sha)
            self.assertEqual(trust.check_knobs_anchor(root=str(repo_dir), receipt=rec), [])

    def test_v2_oidc_attestation_and_key_rotation_compatibility(self) -> None:
        import trust  # type: ignore[import-not-found]
        import trust_core  # type: ignore[import-not-found]

        root = Path(self.tmp.name)
        suite_dir = root / "suite_latest"
        seal_d = self._make_suite(suite_dir)
        seal_raw = (suite_dir / "zreflect" / "SEAL.json").read_bytes()
        seal_sha = hashlib.sha256(seal_raw).hexdigest()
        repo = trust_core.DEFAULT_UPSTREAM_REPO
        wf = trust_core.DEFAULT_UPSTREAM_WORKFLOW
        ref = trust_core.DEFAULT_UPSTREAM_REF
        good_entry = _fake_gh_entry(repo=repo, wf=wf, ref=ref, digest=seal_sha)

        self.assertEqual(trust.verify_attest_problems(suite_dir, verify_attest_fn=lambda *_a: (True, [good_entry])), [])
        # Mismatched workflow, self-hosted runner, wrong digest, missing attestation, and absent verifier fail closed
        bad_wf = _fake_gh_entry(repo=repo, wf=f"{repo}/.github/workflows/other.yml", ref=ref, digest=seal_sha)
        bad_runner = _fake_gh_entry(repo=repo, wf=wf, ref=ref, digest=seal_sha, runner="self-hosted")
        bad_digest = _fake_gh_entry(repo=repo, wf=wf, ref=ref, digest="0" * 64)
        self.assertEqual(
            [p.code for p in trust.verify_attest_problems(suite_dir, verify_attest_fn=lambda *_a: (True, [bad_wf]))],
            ["approval.scope_mismatch"],
        )
        self.assertEqual(
            [p.code for p in trust.verify_attest_problems(suite_dir, verify_attest_fn=lambda *_a: (True, [bad_runner]))],
            ["approval.scope_mismatch"],
        )
        self.assertEqual(
            [p.code for p in trust.verify_attest_problems(suite_dir, verify_attest_fn=lambda *_a: (True, [bad_digest]))],
            ["approval.hash_mismatch"],
        )
        self.assertEqual(
            [p.code for p in trust.verify_attest_problems(suite_dir, verify_attest_fn=lambda *_a: (False, "attestation_missing"))],
            ["approval.receipt_required"],
        )
        self.assertEqual(
            [p.code for p in trust_core.verify_suite_attestation(seal_d, verify_attest_fn=None, seal_sha256=seal_sha)],
            ["approval.crypto_unavailable"],
        )

        # Normal approver receipts still carry TTL (~3600s)
        normal_rec = self._approve_file_edit("org/compat", "knobs.json", "NONE", "f" * 64)
        n_pay = trust_core.receipt_body(normal_rec)
        self.assertLessEqual(n_pay["expires_at"] - n_pay["issued_at"], 3700)

        # key.rotate stays non-delegable and owner-signed key.rotate receipt satisfies eval_anchors_diff
        base_anc = {
            "schema": 2, "repo": "org/compat", "approver_pub": self.store.key_info()[0],
            "revoked_ids": [], "suite_tree_sha256": seal_d["tree_sha256"],
            "knobs_sha256": "NONE", "local_scripts": {}, "policy_files": {}, "questions": {},
        }
        next_anc = {**base_anc, "approver_pub": "rotated-pub-placeholder"}
        prev_k = trust_core.anchor_keys_digest(base_anc)
        cur_k = trust_core.anchor_keys_digest(next_anc)
        rot_sub = _post_json(self.base_url + "/requests", {
            "repo": "org/compat", "action": "key.rotate", "target_path": "ANCHORS.json",
            "prev_sha256": prev_k, "target_sha256": cur_k,
        })
        rot_dec = _post_json(
            self.base_url + "/api/decide",
            {"req_id": rot_sub["id"], "mode": "single"},
            headers={"X-Approver-Pass": self.owner_pw},
        )
        self.assertEqual(
            trust_core.eval_anchors_diff(
                base_anc, next_anc, receipt=rot_dec["receipt"],
                repo_name="org/compat", verify_sig_fn=trust.verify_signature,
            ),
            [],
        )
        delegated = crypto.sign_receipt(self.store.priv, {**trust_core.receipt_body(rot_dec["receipt"]), "delegation_id": "d-1"})
        self.assertEqual(
            [p.code for p in trust_core.eval_anchors_diff(
                base_anc, next_anc, receipt=delegated,
                repo_name="org/compat", verify_sig_fn=trust.verify_signature,
            )],
            ["approval.scope_mismatch"],
        )

    def test_q43_hybrid_pq_signing_and_multi_algorithm_agility(self) -> None:
        import base64

        import trust  # type: ignore[import-not-found]
        import trust_core  # type: ignore[import-not-found]
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, mldsa, rsa, x25519

        root = Path(self.tmp.name)
        # 1. Multi-algorithm load_or_create_keypair + sign_receipt; Einfacht accepts Ed25519/ML-DSA-65 only since c4e1296
        algs: list[tuple[str, object, bool]] = [
            ("ed25519", ed25519.Ed25519PrivateKey.generate(), True),
            ("mldsa65", mldsa.MLDSA65PrivateKey.generate(), True),
            ("ed448", ed448.Ed448PrivateKey.generate(), False),
            ("ecdsa", ec.generate_private_key(ec.SECP256R1()), False),
        ]
        for name, priv, einfacht_supported in algs:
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
            payload = trust_core.canonical_payload(rec)
            ok, err = trust.verify_signature(payload, rec["sig"], pub_pem)
            if einfacht_supported:
                self.assertTrue(ok, (name, err))
            else:
                self.assertEqual((ok, err), (False, "signature_invalid"))
                sig_bytes = base64.b64decode(rec["sig"])
                pub_obj = loaded_priv.public_key()
                if isinstance(pub_obj, ec.EllipticCurvePublicKey):
                    pub_obj.verify(sig_bytes, payload, ec.ECDSA(hashes.SHA256()))
                else:
                    pub_obj.verify(sig_bytes, payload)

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
                "revoked_ids": [],
                "knobs_sha256": "NONE",
                "local_scripts": {}, "policy_files": {}, "questions": {},
            })
            sub = _post_json(h_url + "/requests", {
                "repo": "org/hybrid", "action": "file.edit",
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
                "revoked_ids": [],
                "knobs_sha256": "NONE",
                "local_scripts": {}, "policy_files": {}, "questions": {},
            })
            self.assertEqual(trust.check_knobs_anchor(root=str(repo_dir), receipt=rec), [])
        finally:
            h_srv.shutdown()
            h_srv.server_close()
            h_store.close()

    def test_submit_cli_fallback_404_keeps_immutable_pending_rows(self) -> None:
        import trust  # type: ignore[import-not-found]

        root = Path(self.tmp.name)
        repo_dir = root / "reconcile-cli"
        _copy_suite_scaffold(repo_dir)
        (repo_dir / "knobs.json").write_text(
            '{"REFLECT_RUFF": "reflect-local/ruff.toml"}\n', encoding="utf-8", newline="\n"
        )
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
        import trust  # type: ignore[import-not-found]

        root = Path(self.tmp.name)
        repo_dir = root / "auto-cli"
        _copy_suite_scaffold(repo_dir)
        (repo_dir / "knobs.json").write_text(
            '{"REFLECT_RUFF": "reflect-local/ruff.toml"}\n', encoding="utf-8", newline="\n"
        )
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
