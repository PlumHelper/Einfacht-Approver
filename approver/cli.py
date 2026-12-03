"""CLI entrypoint for Einfacht Approver v2 daemon."""
from __future__ import annotations

import argparse
import contextlib
import os
import ssl
import sys
import threading
from pathlib import Path, PureWindowsPath

from . import crypto
from .server import create_server
from .store import ApproverStore


def default_paths() -> dict[str, str]:
    """Return OS-aware default paths (`%PROGRAMDATA%\\einfacht-approver\\{config,state}` on Windows)."""
    if os.name == "nt":
        prog = os.environ.get("PROGRAMDATA") or next(
            (v for k, v in os.environ.items() if k.upper() == "PROGRAMDATA" and v),
            r"C:\ProgramData",
        )
        base = PureWindowsPath((prog or r"C:\ProgramData").strip() or r"C:\ProgramData") / "einfacht-approver"
        cfg = base / "config"
        return {
            "pub_dir": str(base),
            "tls_cert": str(cfg / "tls.crt"),
            "tls_key": str(cfg / "tls.key"),
            "state_dir": str(base / "state"),
            "pass_file": str(cfg / "admin.pass"),
        }
    return {
        "pub_dir": "/etc/einfacht-approver",
        "tls_cert": "/etc/einfacht-approver/tls.crt",
        "tls_key": "/etc/einfacht-approver/tls.key",
        "state_dir": "/var/lib/einfacht-approver",
        "pass_file": "/etc/einfacht-approver/admin.pass",
    }


def _run_admin_cmd(args: argparse.Namespace, store: ApproverStore) -> int | None:
    if args.list_keychains:
        for tid, repos in store.list_all_keychains().items():
            print(f"{tid}: {', '.join(repos)}")
        return 0
    if args.bind_keychain:
        if len(args.bind_keychain) < 2:
            raise SystemExit("usage: --bind-keychain <THREAD_ID> <REPO1,REPO2,...>")
        ap_name = args.bind_keychain[0]
        raw_repos = [r for arg in args.bind_keychain[1:] for r in arg.split(",")]
        bound = store.bind_keychain_many(ap_name, raw_repos)
        print(f"bound thread={ap_name!r} repos={bound}")
        return 0
    if args.issue_thread_token:
        tid = args.issue_thread_token[0]
        if args.repos:
            store.bind_keychain_many(tid, args.repos.split(","))
        print(store.issue_thread_token(tid))
        return 0
    return None


def _serve(args: argparse.Namespace, store: ApproverStore) -> None:
    srv = create_server(args.host, args.port, store)
    tls_srv = None
    try:
        if args.tls_port > 0:
            cert_p, key_p = Path(args.tls_cert), Path(args.tls_key)
            if not cert_p.is_file() or not key_p.is_file():
                raise SystemExit(f"missing TLS cert/key: {cert_p} / {key_p}")
            crypto.restrict_private_path(key_p, is_dir=False)
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ssl_ctx.load_cert_chain(certfile=str(cert_p), keyfile=str(key_p))
            tls_srv = create_server(args.tls_host, args.tls_port, store, ssl_context=ssl_ctx)
            threading.Thread(target=tls_srv.serve_forever, name="approver-tls", daemon=True).start()
        with contextlib.suppress(KeyboardInterrupt):
            srv.serve_forever()
    finally:
        if tls_srv is not None:
            tls_srv.shutdown()
            tls_srv.server_close()
        srv.server_close()


def main(argv: list[str] | None = None) -> int:
    defaults = default_paths()
    parser = argparse.ArgumentParser(description="Einfacht Approver v2 Control Plane")
    parser.add_argument("--host", default=os.environ.get("APPROVER_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("APPROVER_PORT", "18443")))
    parser.add_argument("--tls-host", default=os.environ.get("APPROVER_TLS_HOST", "127.0.0.1"))
    parser.add_argument("--tls-port", type=int, default=int(os.environ.get("APPROVER_TLS_PORT", "0")))
    parser.add_argument("--tls-cert", default=os.environ.get("APPROVER_TLS_CERT", defaults["tls_cert"]))
    parser.add_argument("--tls-key", default=os.environ.get("APPROVER_TLS_KEY", defaults["tls_key"]))
    parser.add_argument("--state-dir", default=os.environ.get("APPROVER_STATE_DIR", defaults["state_dir"]))
    parser.add_argument("--pass-file", default=os.environ.get("APPROVER_PASS_FILE", defaults["pass_file"]))
    parser.add_argument("--pub-dir", default=os.environ.get("APPROVER_PUB_DIR", defaults["pub_dir"]),
                        help="Windows public key install directory for --harden-win-acl")
    parser.add_argument("--hash-pass", action="store_true", help="Read passphrase from stdin and print PBKDF2 hash")
    parser.add_argument("--harden-win-acl", action="store_true",
                        help="Isolate state/config/keys to SYSTEM + Administrators via icacls and publish signing_pub.pem")
    parser.add_argument("--issue-thread-token", nargs=1, metavar="THREAD_ID",
                        help="Issue a bearer token for THREAD_ID (combine with --repos to bind in one step)")
    parser.add_argument("--repos", default="",
                        help="Comma-separated repos to bind when using --issue-thread-token")
    parser.add_argument("--bind-keychain", nargs="+", metavar="ARG",
                        help="Bind repos to THREAD_ID: --bind-keychain <THREAD_ID> <REPO1,REPO2,...>")
    parser.add_argument("--list-keychains", action="store_true", help="List all THREAD_ID -> bound repos")
    args = parser.parse_args(argv)

    if args.hash_pass:
        pw = sys.stdin.read().rstrip("\r\n")
        print(crypto.hash_passphrase(pw))
        return 0
    if args.harden_win_acl:
        if os.name != "nt":
            print("--harden-win-acl requires Windows (use chmod 0700/0600 on POSIX)", file=sys.stderr)
            return 1
        try:
            paths = crypto.harden_windows_acl(
                Path(args.state_dir),
                Path(args.pass_file),
                tls_cert=Path(args.tls_cert),
                tls_key=Path(args.tls_key),
                pub_dir=Path(args.pub_dir),
            )
        except (PermissionError, RuntimeError) as exc:
            print(str(exc), file=sys.stderr)
            return 1
        for p in paths:
            print(f"hardened: {p}")
        return 0

    store = ApproverStore(Path(args.state_dir), Path(args.pass_file))
    try:
        rc = _run_admin_cmd(args, store)
        if rc is not None:
            return rc
        _serve(args, store)
    finally:
        store.close()
    return 0
