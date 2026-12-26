#!/usr/bin/env python3
"""Standalone stdlib HTTP CLI client (`einfacht-approve`) for Einfacht Approver v2."""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_URL = "http://127.0.0.1:18443"
DEFAULT_TIMEOUT = 15.0


class ClientError(RuntimeError):
    """Raised for HTTP, network, or local input errors reported cleanly to stderr."""


def _read_secret_file(path_str: str, label: str) -> str:
    p = Path(path_str)
    try:
        val = p.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ClientError(f"cannot read {label} {path_str!r}: {exc}") from exc
    if not val:
        raise ClientError(f"{label} {path_str!r} is empty")
    return val


def _resolve_auth_headers(args: argparse.Namespace) -> dict[str, str]:
    tok = getattr(args, "token", None)
    if tok:
        return {"Authorization": f"Bearer {tok.strip()}"}
    tok_file = getattr(args, "token_file", None)
    if tok_file:
        return {"Authorization": f"Bearer {_read_secret_file(tok_file, 'token file')}"}
    env_tok = os.environ.get("APPROVER_TOKEN", "").strip()
    if env_tok:
        return {"Authorization": f"Bearer {env_tok}"}
    if getattr(args, "pass_stdin", False):
        pw = sys.stdin.read().rstrip("\r\n")
        if not pw:
            raise ClientError("stdin passphrase is empty")
        return {"X-Approver-Pass": pw}
    pw_file = getattr(args, "pass_file", None) or os.environ.get("APPROVER_PASS_FILE", "").strip()
    if pw_file:
        return {"X-Approver-Pass": _read_secret_file(pw_file, "passphrase file")}
    return {}


def _validate_base_url(raw_url: str) -> str:
    url = raw_url.strip().rstrip("/")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ClientError(f"invalid --url {raw_url!r}: expected http(s)://host[:port]")
    return url


def _format_http_error(code: int, raw_body: str, had_auth: bool) -> str:
    detail = raw_body.strip()
    try:
        parsed = json.loads(raw_body)
        if isinstance(parsed, dict):
            err = str(parsed.get("error") or "")
            msg = str(parsed.get("detail") or "")
            detail = f"{err}: {msg}" if (err and msg) else (err or msg or detail)
    except ValueError:
        pass
    hint = " (pass --token, --token-file, --pass-stdin, --pass-file, or APPROVER_TOKEN)" if code == 403 and not had_auth else ""
    return f"HTTP {code}: {detail or 'request failed'}{hint}"


def _http_json(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    auth_headers: dict[str, str],
) -> dict[str, Any]:
    headers = dict(auth_headers)
    data: bytes | None = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(base_url + path, data=data, headers=headers, method=method)  # noqa: S310 - scheme validated as http/https
    try:
        with urllib.request.urlopen(req, timeout=DEFAULT_TIMEOUT) as resp:  # noqa: S310 - scheme validated as http/https
            raw = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        with exc:
            err_body = exc.read().decode("utf-8", errors="replace")
        raise ClientError(_format_http_error(exc.code, err_body, bool(auth_headers))) from exc
    except urllib.error.URLError as exc:
        raise ClientError(f"request failed: {exc.reason}") from exc
    try:
        parsed = json.loads(raw)
    except ValueError as exc:
        raise ClientError(f"server returned non-JSON response: {raw[:200]!r}") from exc
    if not isinstance(parsed, dict):
        raise ClientError(f"unexpected JSON response type: {type(parsed).__name__}")
    return parsed


def _filter_list_by_repo(resp: dict[str, Any], repo: str) -> dict[str, Any]:
    out = dict(resp)
    for key in ("requests", "pending"):
        items = out.get(key)
        if isinstance(items, list):
            out[key] = [item for item in items if isinstance(item, dict) and item.get("repo") == repo]
    return out


def _print_request_summary(item: dict[str, Any]) -> None:
    rec = item.get("receipt")
    extras: list[str] = []
    if isinstance(rec, dict) and rec.get("id"):
        extras.append(f"receipt={rec['id']}")
    if item.get("deny_reason"):
        extras.append(f"reason={item['deny_reason']}")
    suffix = ("  " + " ".join(extras)) if extras else ""
    print(f"{item.get('id', '')}  {item.get('display_id', '')}  {item.get('status', '')}{suffix}")


def _render_human(cmd: str, data: dict[str, Any]) -> None:
    if cmd == "list":
        items = data.get("requests") or []
        if not items:
            print("(no requests)")
            return
        for it in items:
            print(
                f"{it.get('id', '')}  {it.get('display_id', '')}  {it.get('status', '')}  "
                f"{it.get('repo', '')}  {it.get('action', '')}  {it.get('target_path', '')}"
            )
    elif cmd == "show":
        _print_show(data)
    elif cmd == "batch":
        for it in data.get("results") or []:
            _print_request_summary(it)
    elif cmd == "revoke":
        print(f"revoked {data.get('revoked', '')}")
    else:
        _print_request_summary(data)


def _print_show(data: dict[str, Any]) -> None:
    keys = (
        "id", "display_id", "status", "repo", "action", "target_path",
        "agent_id", "prev_sha256", "target_sha256", "suite_seq", "deny_reason",
    )
    for k in keys:
        if data.get(k) is not None and data.get(k) != "":
            print(f"{k}: {data[k]}")
    rec = data.get("receipt")
    if isinstance(rec, dict) and rec.get("id"):
        print(f"receipt_id: {rec['id']}")
    if data.get("diff_summary"):
        print(f"diff_summary:\n{data['diff_summary']}")
    if data.get("target_content"):
        print(f"target_content:\n{data['target_content']}")


def _cmd_list(args: argparse.Namespace, base_url: str, auth_headers: dict[str, str]) -> dict[str, Any]:
    status = args.status
    if status == "all":
        path = "/api/requests"
    elif status:
        path = f"/api/requests?{urllib.parse.urlencode({'status': status})}"
    else:
        path = "/api/pending"
    data = _http_json(base_url, path, auth_headers=auth_headers)
    return _filter_list_by_repo(data, args.repo) if args.repo else data


def _dispatch(args: argparse.Namespace, base_url: str, auth_headers: dict[str, str]) -> dict[str, Any]:
    cmd = args.command
    if cmd == "list":
        return _cmd_list(args, base_url, auth_headers)
    if cmd == "show":
        key = urllib.parse.quote(args.req_id, safe="")
        return _http_json(base_url, f"/requests/{key}", auth_headers=auth_headers)
    if cmd == "approve":
        return _http_json(
            base_url, "/api/decide", method="POST",
            body={"req_id": args.req_id, "mode": "single"}, auth_headers=auth_headers,
        )
    if cmd == "deny":
        return _http_json(
            base_url, "/api/decide", method="POST",
            body={"req_id": args.req_id, "mode": "deny", "deny_reason": args.reason}, auth_headers=auth_headers,
        )
    if cmd == "batch":
        mode = "single" if args.decision == "approve" else "deny"
        decisions = [
            {"req_id": rid, "mode": mode, **({"deny_reason": args.reason} if mode == "deny" and args.reason else {})}
            for rid in args.req_ids
        ]
        return _http_json(
            base_url, "/api/decide-batch", method="POST",
            body={"decisions": decisions}, auth_headers=auth_headers,
        )
    if cmd == "withdraw":
        return _http_json(
            base_url, "/api/withdraw", method="POST",
            body={"req_id": args.req_id, "reason": args.reason}, auth_headers=auth_headers,
        )
    return _http_json(
        base_url, "/api/revoke", method="POST",
        body={"id": args.target_id}, auth_headers=auth_headers,
    )


def _common_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--url", default=argparse.SUPPRESS, help="Approver base URL (env: APPROVER_URL)")
    common.add_argument("--token", default=argparse.SUPPRESS, help="Bearer token ef-tok-... (env: APPROVER_TOKEN)")
    common.add_argument("--token-file", default=argparse.SUPPRESS, help="Path to file containing Bearer token")
    common.add_argument("--pass-stdin", action="store_true", default=argparse.SUPPRESS, help="Read passphrase from stdin")
    common.add_argument("--pass-file", default=argparse.SUPPRESS, help="Path to passphrase file (env: APPROVER_PASS_FILE)")
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Emit raw JSON response")
    return common


def _build_parser() -> argparse.ArgumentParser:
    common = _common_parser()
    parser = argparse.ArgumentParser(
        prog="einfacht-approve",
        description="Standalone HTTP client CLI for Einfacht Approver v2",
        parents=[common],
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", parents=[common], help="List pending (or filtered) requests")
    p_list.add_argument("--status", default="", help="Status filter (pending, approved, denied, withdrawn, or all)")
    p_list.add_argument("--repo", default="", help="Filter results client-side to a single repo")

    p_show = sub.add_parser("show", parents=[common], help="Show one request by id or display_id")
    p_show.add_argument("req_id", help="Request id or display_id")

    p_app = sub.add_parser("approve", parents=[common], help="Approve one pending request")
    p_app.add_argument("req_id", help="Request id")

    p_deny = sub.add_parser("deny", parents=[common], help="Deny one pending request")
    p_deny.add_argument("req_id", help="Request id")
    p_deny.add_argument("--reason", default="", help="Deny reason")

    p_batch = sub.add_parser("batch", parents=[common], help="Atomically approve or deny multiple requests")
    p_batch.add_argument("decision", choices=("approve", "deny"), help="Batch action")
    p_batch.add_argument("req_ids", nargs="+", help="Request ids")
    p_batch.add_argument("--reason", default="", help="Deny reason (when decision is deny)")

    p_wd = sub.add_parser("withdraw", parents=[common], help="Withdraw a pending request")
    p_wd.add_argument("req_id", help="Request id")
    p_wd.add_argument("--reason", default="", help="Withdraw reason")

    p_rev = sub.add_parser("revoke", parents=[common], help="Revoke a request/receipt id")
    p_rev.add_argument("target_id", help="Request id or receipt id")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        base_url = _validate_base_url(getattr(args, "url", None) or os.environ.get("APPROVER_URL") or DEFAULT_URL)
        auth_headers = _resolve_auth_headers(args)
        data = _dispatch(args, base_url, auth_headers)
    except ClientError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if getattr(args, "json", False):
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        _render_human(args.command, data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
