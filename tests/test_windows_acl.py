"""Tests for OS-aware Approver paths and Windows SID-based NTFS ACL isolation."""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from approver import cli, crypto
from approver.store import ApproverStore


def _read_win_sddl(path: Path) -> str:
    resolved = path.resolve()
    with tempfile.TemporaryDirectory() as dump_dir:
        acl_file = Path(dump_dir) / "acl.txt"
        res = subprocess.run(
            [crypto._resolve_icacls(), str(resolved), "/save", str(acl_file)],
            check=False,
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise AssertionError(
                f"icacls /save failed rc={res.returncode} stdout={res.stdout!r} stderr={res.stderr!r}"
            )
        raw = acl_file.read_bytes()
        text = raw.decode("utf-16-le").lstrip("\ufeff") if b"\x00" in raw else raw.decode("utf-8", errors="replace")
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        for ln in lines:
            if "D:" in ln:
                return ln
        raise AssertionError(f"No DACL SDDL line found for {resolved}: {lines!r}")


def _dacl_trustees(sddl: str) -> tuple[str, dict[str, str]]:
    """Return `(dacl_flags, {trustee_sid: rights})` from a Windows SDDL string."""
    after_d = sddl.split("D:", 1)[1]
    dacl_only = after_d.split("S:", 1)[0]
    flags = dacl_only.split("(", 1)[0]
    trustees: dict[str, str] = {}
    for ace in re.findall(r"\(([^)]+)\)", dacl_only):
        parts = ace.split(";")
        if len(parts) >= 6 and parts[0] == "A":
            trustees[parts[5]] = parts[2]
    return flags, trustees


class WindowsPathsAndAclUnitTests(unittest.TestCase):
    def test_default_paths_posix_and_windows(self) -> None:
        with patch.object(cli.os, "name", "posix"):
            posix_paths = cli.default_paths()
            self.assertEqual(posix_paths["state_dir"], "/var/lib/einfacht-approver")
            self.assertEqual(posix_paths["pass_file"], "/etc/einfacht-approver/admin.pass")
            self.assertEqual(posix_paths["pub_dir"], "/etc/einfacht-approver")

        env_clean = {k: v for k, v in os.environ.items() if k.upper() != "PROGRAMDATA"}
        env_clean["ProgramData"] = r"D:\WinData"
        with patch.object(cli.os, "name", "nt"), patch.dict(cli.os.environ, env_clean, clear=True):
            win_paths = cli.default_paths()
            self.assertIn("WinData", win_paths["state_dir"])
            self.assertTrue(win_paths["state_dir"].endswith("state"))
            self.assertTrue(win_paths["pass_file"].endswith("admin.pass"))
            self.assertIn("config", win_paths["pass_file"])
            self.assertIn("einfacht-approver", win_paths["pub_dir"])

    def test_build_icacls_command_uses_language_neutral_sids(self) -> None:
        dir_cmd = crypto.build_icacls_command(Path("C:/ProgramData/einfacht-approver/state"), is_dir=True)
        self.assertEqual(dir_cmd[2:4], ["/inheritance:r", "/grant:r"])
        self.assertIn("*S-1-5-18:(OI)(CI)F", dir_cmd)
        self.assertIn("*S-1-5-32-544:(OI)(CI)F", dir_cmd)
        self.assertFalse(any("S-1-5-32-545" in arg for arg in dir_cmd))

        file_cmd = crypto.build_icacls_command(Path("C:/ProgramData/einfacht-approver/state/signing_key.pem"), is_dir=False)
        self.assertIn("*S-1-5-18:F", file_cmd)
        self.assertIn("*S-1-5-32-544:F", file_cmd)
        self.assertFalse(any("(OI)" in arg for arg in file_cmd))

        pub_dir_cmd = crypto.build_icacls_command(
            Path("C:/ProgramData/einfacht-approver"),
            is_dir=True,
            public_read=True,
            inherit_users_read=False,
        )
        self.assertIn("*S-1-5-32-545:RX", pub_dir_cmd)

        pub_file_cmd = crypto.build_icacls_command(
            Path("C:/ProgramData/einfacht-approver/signing_pub.pem"),
            is_dir=False,
            public_read=True,
        )
        self.assertIn("*S-1-5-32-545:R", pub_file_cmd)

    def test_restrict_windows_acl_raises_on_nonzero_icacls(self) -> None:
        with patch.object(crypto.subprocess, "run", return_value=SimpleNamespace(returncode=5, stderr="Access is denied.", stdout="")) as m_run:
            with self.assertRaises(PermissionError):
                crypto.restrict_windows_acl(Path("dummy.pem"), is_dir=False)
            self.assertEqual(m_run.call_count, 1)

        with patch.object(crypto.os, "name", "posix"):
            self.assertEqual(cli.main(["--harden-win-acl"]), 1)

    @unittest.skipUnless(os.name == "nt", "Requires live Windows NTFS + icacls.exe")
    def test_live_windows_ntfs_acl_isolation_and_harden_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "einfacht-approver"
            cfg = base / "config"
            state = base / "state"
            cfg.mkdir(parents=True)
            pass_file = cfg / "admin.pass"
            pass_file.write_text(crypto.hash_passphrase("win-owner-secret") + "\n", encoding="utf-8")
            # Seed explicit non-admin read grants to verify --harden-win-acl strips them
            subprocess.run(
                [crypto._resolve_icacls(), str(pass_file), "/grant", f"{crypto.WIN_SID_USERS}:R", "*S-1-1-0:R"],
                check=True,
                capture_output=True,
                text=True,
            )

            store = ApproverStore(state, pass_file)
            store.close()

            rc = cli.main([
                "--harden-win-acl",
                "--state-dir", str(state),
                "--pass-file", str(pass_file),
                "--tls-cert", str(cfg / "tls.crt"),
                "--tls-key", str(cfg / "tls.key"),
                "--pub-dir", str(base),
            ])
            self.assertEqual(rc, 0)

            admin_sids = {"SY", "S-1-5-18", "BA", "S-1-5-32-544", "LA"}
            for private_target in (state, cfg, pass_file, state / "signing_key.pem", state / "approver.db"):
                flags, trustees = _dacl_trustees(_read_win_sddl(private_target))
                self.assertIn("P", flags, (private_target, flags))
                self.assertTrue(set(trustees).issubset(admin_sids), (private_target, trustees))
                self.assertTrue({"SY", "BA"}.issubset(trustees), (private_target, trustees))

            pub_dst = base / "signing_pub.pem"
            self.assertTrue(pub_dst.is_file())
            self.assertEqual(pub_dst.read_bytes(), (state / "signing_pub.pem").read_bytes())
            pub_flags, pub_trustees = _dacl_trustees(_read_win_sddl(pub_dst))
            self.assertIn("P", pub_flags)
            self.assertTrue({"BU", "S-1-5-32-545"}.intersection(pub_trustees), pub_trustees)
            bu_rights = pub_trustees.get("BU") or pub_trustees.get("S-1-5-32-545", "")
            self.assertNotIn("FA", bu_rights)
            self.assertNotIn("GA", bu_rights)


if __name__ == "__main__":
    unittest.main()
