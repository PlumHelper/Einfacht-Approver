"""Multi-algorithm & hybrid PQC signing, verification, and PBKDF2 passphrase hashing for Approver v2."""
from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:  # pragma: no cover - optional on cryptography < 44
    mldsa = None  # type: ignore[assignment]

_SIG_FIELDS = frozenset({"sig", "pq_sig"})
WIN_SID_SYSTEM = "*S-1-5-18"
WIN_SID_ADMINS = "*S-1-5-32-544"
WIN_SID_USERS = "*S-1-5-32-545"


def _resolve_icacls() -> str:
    sys_root = Path(os.environ.get("SYSTEMROOT") or r"C:\Windows")
    candidate = sys_root / "System32" / "icacls.exe"
    if candidate.is_file():
        return str(candidate)
    return shutil.which("icacls") or "icacls"


def is_windows_admin() -> bool:
    """Return `True` when running on Windows with Administrator or `SYSTEM` privileges."""
    if os.name != "nt":
        return False
    try:
        shell32 = getattr(ctypes, "windll", None)
        return bool(shell32 is not None and shell32.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def build_icacls_command(
    path: Path,
    *,
    is_dir: bool,
    public_read: bool = False,
    inherit_users_read: bool = True,
) -> list[str]:
    """Build language-neutral `icacls` command isolating `path` to `SYSTEM` and `Administrators`."""
    perm_admin = "(OI)(CI)F" if is_dir else "F"
    grants = [f"{WIN_SID_SYSTEM}:{perm_admin}", f"{WIN_SID_ADMINS}:{perm_admin}"]
    if public_read:
        perm_user = "(OI)(CI)RX" if (is_dir and inherit_users_read) else ("RX" if is_dir else "R")
        grants.append(f"{WIN_SID_USERS}:{perm_user}")
    return [_resolve_icacls(), str(path), "/inheritance:r", "/grant:r", *grants]


def restrict_windows_acl(
    path: Path,
    *,
    is_dir: bool | None = None,
    public_read: bool = False,
    inherit_users_read: bool = True,
) -> list[str]:
    """Run `icacls` to restrict `path` ACLs to language-neutral `SYSTEM` (`*S-1-5-18`) and `Administrators` (`*S-1-5-32-544`)."""
    dir_mode = path.is_dir() if is_dir is None else is_dir
    cmd = build_icacls_command(
        path,
        is_dir=dir_mode,
        public_read=public_read,
        inherit_users_read=inherit_users_read,
    )
    res = subprocess.run(cmd, check=False, capture_output=True, text=True)  # noqa: S603
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or f"rc={res.returncode}").strip()
        raise PermissionError(f"icacls failed for {path}: {detail}")
    if not public_read:
        prune_cmd = [cmd[0], str(path), "/remove", "*S-1-3-4", WIN_SID_USERS, "*S-1-5-11", "*S-1-1-0"]
        rem = subprocess.run(prune_cmd, check=False, capture_output=True, text=True)  # noqa: S603
        if rem.returncode != 0:
            detail = (rem.stderr or rem.stdout or f"rc={rem.returncode}").strip()
            raise PermissionError(f"icacls remove failed for {path}: {detail}")
    return cmd


def restrict_private_path(path: Path, *, is_dir: bool) -> None:
    """Enforce owner-only access on `path` (`chmod` on POSIX; `icacls` SID ACL when elevated on Windows)."""
    if os.name == "nt":
        if path.exists() and is_windows_admin():
            restrict_windows_acl(path, is_dir=is_dir)
        return
    if path.exists():
        path.chmod(0o700 if is_dir else 0o600)


def _sync_public_pem(src: Path, dst_dir: Path, name: str, hardened: list[Path]) -> None:
    if not src.is_file():
        return
    dst = dst_dir / name
    dst.write_bytes(src.read_bytes())
    restrict_windows_acl(dst, is_dir=False, public_read=True)
    hardened.append(dst)


def _harden_items(items: list[tuple[Path | None, bool]], hardened: list[Path]) -> None:
    for item, is_dir in items:
        if item is None:
            continue
        exists = item.is_dir() if is_dir else item.is_file()
        if exists:
            restrict_windows_acl(item, is_dir=is_dir)
            hardened.append(item)


def harden_windows_acl(
    state_dir: Path,
    pass_file: Path,
    *,
    tls_cert: Path | None = None,
    tls_key: Path | None = None,
    pub_dir: Path | None = None,
) -> list[Path]:
    """Apply `SYSTEM` + `Administrators` NTFS ACL isolation across Approver config, state, keys, and SQLite files."""
    if os.name != "nt":
        raise RuntimeError("--harden-win-acl requires Windows (use chmod 0700/0600 on POSIX)")
    hardened: list[Path] = []
    targets: list[tuple[Path | None, bool]] = [(state_dir, True), (pass_file.parent, True)]
    targets.extend(
        (state_dir / fname, False)
        for fname in ("signing_key.pem", "pq_signing_key.pem", "approver.db", "approver.db-wal", "approver.db-shm")
    )
    targets.extend([(pass_file, False), (tls_key, False), (tls_cert, False)])
    _harden_items(targets, hardened)
    if pub_dir is not None:
        pub_dir.mkdir(parents=True, exist_ok=True)
        restrict_windows_acl(pub_dir, is_dir=True, public_read=True, inherit_users_read=False)
        hardened.append(pub_dir)
        for name in ("signing_pub.pem", "pq_signing_pub.pem"):
            _sync_public_pem(state_dir / name, pub_dir, name, hardened)
    return hardened


@dataclass(frozen=True)
class HybridSigningKey:
    """Paired classical + post-quantum signing keys loaded from `state_dir`."""

    primary: Any
    pq_priv: Any
    pq_pub_pem: str

    def public_key(self) -> Any:
        return self.primary.public_key()

    def sign(self, data: bytes) -> bytes:
        return _sign_bytes(self.primary, data)


def _is_supported_private_key(key: Any) -> bool:
    if isinstance(key, (Ed25519PrivateKey, ed448.Ed448PrivateKey, ec.EllipticCurvePrivateKey)):
        return True
    return mldsa is not None and isinstance(
        key, (mldsa.MLDSA44PrivateKey, mldsa.MLDSA65PrivateKey, mldsa.MLDSA87PrivateKey)
    )


def _sign_bytes(priv: Any, data: bytes) -> bytes:
    if isinstance(priv, ec.EllipticCurvePrivateKey):
        return priv.sign(data, ec.ECDSA(hashes.SHA256()))
    return priv.sign(data)


def canonical_bytes(obj: dict[str, Any]) -> bytes:
    """Deterministic UTF-8 JSON bytes for signing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _write_private_pem(key_path: Path, data: bytes) -> None:
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
    finally:
        restrict_private_path(key_path, is_dir=False)


def _load_or_create_single_key(
    key_path: Path, pub_path: Path, *, create_if_missing: bool
) -> tuple[Any, str] | None:
    if key_path.is_file():
        loaded = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        if not _is_supported_private_key(loaded):
            raise ValueError(f"{key_path.name} has unsupported key type")
        priv: Any = loaded
    elif create_if_missing:
        priv = Ed25519PrivateKey.generate()
        _write_private_pem(
            key_path,
            priv.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )
    else:
        return None
    pub_pem_bytes = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_pem = pub_pem_bytes.decode("ascii")
    if not pub_path.is_file() or pub_path.read_bytes() != pub_pem_bytes:
        pub_path.write_bytes(pub_pem_bytes)
    return priv, pub_pem


def load_or_create_keypair(state_dir: Path) -> tuple[Any, str, str]:
    """Load or generate primary PEM keypair (plus optional `pq_signing_key.pem`); return `(priv, pub_pem, key_id)`."""
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    restrict_private_path(state_dir, is_dir=True)
    res = _load_or_create_single_key(
        state_dir / "signing_key.pem", state_dir / "signing_pub.pem", create_if_missing=True
    )
    assert res is not None
    priv, pub_pem = res
    key_id = hashlib.sha256(pub_pem.encode("ascii")).hexdigest()[:16]
    pq_res = _load_or_create_single_key(
        state_dir / "pq_signing_key.pem", state_dir / "pq_signing_pub.pem", create_if_missing=False
    )
    if pq_res is not None:
        pq_priv, pq_pub_pem = pq_res
        return HybridSigningKey(priv, pq_priv, pq_pub_pem), pub_pem, key_id
    return priv, pub_pem, key_id


def sign_receipt(priv: Any, payload: dict[str, Any], pq_priv: Any = None) -> dict[str, Any]:
    """Sign `payload` with primary key (and optional PQ key) returning `{**payload, 'sig': b64, ...}`."""
    clean = {k: v for k, v in payload.items() if k not in _SIG_FIELDS}
    raw = canonical_bytes(clean)
    primary = priv.primary if isinstance(priv, HybridSigningKey) else priv
    pq = pq_priv if pq_priv is not None else (priv.pq_priv if isinstance(priv, HybridSigningKey) else None)
    out: dict[str, Any] = {**clean, "sig": base64.b64encode(_sign_bytes(primary, raw)).decode("ascii")}
    if pq is not None:
        out["pq_sig"] = base64.b64encode(_sign_bytes(pq, raw)).decode("ascii")
    return out


def hash_passphrase(passphrase: str, salt: bytes | None = None) -> str:
    """Return `salt_hex:dk_hex` PBKDF2-HMAC-SHA256 digest."""
    s = salt if salt is not None else hashlib.sha256(passphrase.encode("utf-8")).digest()[:16]
    dk = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), s, 200_000)
    return f"{s.hex()}:{dk.hex()}"


def parse_pass_entries(raw: str) -> dict[str, tuple[frozenset[str], str, str, bool]]:
    """Parse `admin.pass` lines (`plaintext`, `approver:repos:plaintext`, or PBKDF2 `salt:hash`)."""
    out: dict[str, tuple[frozenset[str], str, str, bool]] = {}
    for ln in raw.splitlines():
        line = ln.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) == 1:
            out["admin"] = (frozenset({"*"}), "", line, True)
        elif len(parts) == 2:
            out["admin"] = (frozenset({"*"}), parts[0], parts[1], False)
        elif len(parts) == 3:
            repos = frozenset(r.strip() for r in parts[1].split(",") if r.strip())
            out[parts[0].strip()] = (repos, "", parts[2], True)
        elif len(parts) == 4:
            repos = frozenset(r.strip() for r in parts[1].split(",") if r.strip())
            out[parts[0].strip()] = (repos, parts[2], parts[3], False)
    return out


def verify_passphrase(raw_entries: str, passphrase: str) -> tuple[str, frozenset[str]] | None:
    """Verify `passphrase` against `admin.pass` contents; return `(approver, allowed_repos)`."""
    if not passphrase:
        return None
    entries = parse_pass_entries(raw_entries)
    for approver, (repos, salt_hex, secret_or_dk, is_plain) in entries.items():
        if is_plain:
            if hmac.compare_digest(passphrase, secret_or_dk):
                return approver, repos
            continue
        try:
            salt = bytes.fromhex(salt_hex)
            expected = bytes.fromhex(secret_or_dk)
        except ValueError:
            continue
        for iters in (200_000, 100_000):
            got = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iters)
            if hmac.compare_digest(got, expected):
                return approver, repos
    return None
