"""Multi-algorithm & hybrid PQC signing, verification, and PBKDF2 passphrase hashing for Approver v2."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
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
        if key_path.exists():
            key_path.chmod(0o600)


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
