"""HTML template loader and SSR fragment assembly for the Approver Web UI."""
from __future__ import annotations

import functools
import html
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import crypto
from .store import NON_DELEGABLE_ACTIONS, ApproverStore

_WEB_DIR = Path(__file__).with_name("web")
_SLOT_RE = re.compile(r"<!--([A-Z0-9_]+)-->")


@functools.lru_cache(maxsize=8)
def _load_template(name: str) -> str:
    return (_WEB_DIR / name).read_text(encoding="utf-8")


def _fill_slots(template: str, slots: dict[str, str]) -> str:
    return _SLOT_RE.sub(lambda m: slots.get(m.group(1), m.group(0)), template)


def request_content_badge(
    req: dict[str, Any],
    *,
    seal_match_fn: Callable[[str, str], bool],
) -> tuple[bool, str, str]:
    """Classify request content integrity into `(verified, badge_text, color)`."""
    return request_content_meta(req, seal_match_fn=seal_match_fn)[:3]


def request_content_meta(
    req: dict[str, Any],
    *,
    seal_match_fn: Callable[[str, str], bool],
) -> tuple[bool, str, str, str]:
    """Classify request content integrity into `(verified, badge_text, color, kind)`."""
    tc = str(req.get("target_content") or "")
    tsha = str(req.get("target_sha256") or "")
    action = str(req.get("action") or "")
    tpath = str(req.get("target_path") or "")
    if tc and crypto.norm_content_sha256(tc) == tsha:
        return True, "CONTENT VERIFIED (sha256 matches target_sha256)", "#1b6e2d", "verified"
    if tpath == "zreflect/SEAL.json" and tc and seal_match_fn(tc, tsha):
        return True, "SEAL TREE DIGEST PRESENT (verify target_content before signing)", "#1b6e2d", "verified"
    if action in ("key.rotate", "suite.switch", "principles.disable") or tsha in ("DELETED", "off", "on", "NONE"):
        return False, "SYMBOLIC / DIGEST TARGET (no raw file hash binding)", "#8a5300", "symbolic"
    return False, "UNVERIFIED SUMMARY (target_content missing, truncated, or hash mismatch — inspect hashes carefully)", "#b00", "unverified"


def _render_keychain_row(tid: str, repos: list[str], tok: str) -> str:
    chips = " ".join(
        f"<form method='post' action='/keychain/unbind' style='display:inline;margin-right:6px'>"
        f"<input type='hidden' name='approver' value='{html.escape(tid)}'>"
        f"<input type='hidden' name='repo' value='{html.escape(repo)}'>"
        f"<code>{html.escape(repo)}</code> <button type='submit' style='font-size:11px'>×</button></form>"
        for repo in repos
    ) or "<span style='color:#888;font-size:12px'>(no repos bound)</span>"
    if tok:
        tok_html = (
            f"<div style='margin-top:4px;font-size:12px'>"
            f"Token: <code style='background:#f3f3f3;padding:2px 6px;border-radius:4px;user-select:all'>{html.escape(tok)}</code> "
            f"<button type='button' data-copy='{html.escape(tok)}' onclick='efCopy(this)' "
            f"style='font-size:11px;padding:2px 8px;cursor:pointer'>Copy Token</button> "
            f"<form method='post' action='/keychain' style='display:inline;margin-left:4px'>"
            f"<input type='hidden' name='approver' value='{html.escape(tid)}'>"
            f"<input type='hidden' name='issue_token' value='1'>"
            f"<button type='submit' style='font-size:11px;padding:2px 6px'>Rotate Token</button></form>"
            f"</div>"
        )
    else:
        tok_html = (
            f"<div style='margin-top:4px;font-size:12px;color:#777'>"
            f"Token: <span>(not stored / legacy hash)</span> "
            f"<form method='post' action='/keychain' style='display:inline;margin-left:4px'>"
            f"<input type='hidden' name='approver' value='{html.escape(tid)}'>"
            f"<input type='hidden' name='issue_token' value='1'>"
            f"<button type='submit' style='font-size:11px;padding:2px 6px'>Generate Token</button></form>"
            f"</div>"
        )
    return f"<li style='margin-bottom:10px'><b><code>{html.escape(tid)}</code></b>: {chips}{tok_html}</li>"


def _render_keychains_section(store: ApproverStore, allowed_repos: frozenset[str], banner: str = "") -> str:
    if "*" not in allowed_repos:
        return ""
    keychains = store.list_all_keychains()
    tokens = store.list_thread_tokens(allowed_repos)
    kc_rows = [
        _render_keychain_row(tid, keychains.get(tid, []), tokens.get(tid, ""))
        for tid in sorted(set(keychains) | set(tokens))
    ]
    banner_html = (
        f"<div style='background:#eef7ee;border:1px solid #4a8;padding:10px;border-radius:6px;margin:10px 0'>{banner}</div>"
        if banner else ""
    )
    return _fill_slots(_load_template("keychains.html"), {
        "BANNER_BLOCK": banner_html,
        "KEYCHAIN_ROWS": "".join(kc_rows) or "<li>No thread keychains bound yet.</li>",
    })


def _render_pending_card(req: dict[str, Any], *, seal_match_fn: Callable[[str, str], bool]) -> str:
    suite_line = (
        f" · seq: <code>{html.escape(str(req['suite_seq']))}</code>"
        if req.get("suite_seq") is not None else ""
    )
    deleg_btn = (
        "" if req["action"] in NON_DELEGABLE_ACTIONS
        else f"<button name='mode' value='delegate_30m' style='padding:8px 12px'>Delegate 30m ({html.escape(req['action'])})</button>"
    )
    verified, badge_txt, badge_color, kind = request_content_meta(req, seal_match_fn=seal_match_fn)
    tc = str(req.get("target_content") or "")
    tc_status = "" if verified else " — UNVERIFIED"
    tc_block = (
        f"<details style='margin:6px 0'><summary style='cursor:pointer;font-size:12px'>"
        f"Target content ({len(tc)} chars{tc_status})</summary>"
        f"<pre style='background:#f9f9f9;border:1px solid #ddd;padding:8px;max-height:260px;overflow:auto'>"
        f"{html.escape(tc)}</pre></details>"
        if tc else "<div style='font-size:12px;color:#888'>(no target_content supplied)</div>"
    )
    sum_label = "Diff summary:" if verified else "Agent-reported summary (UNVERIFIED):"
    return (
        f"<div data-integrity='{kind}' style='border:1px solid #999;border-radius:8px;padding:12px;margin:12px 0'>"
        f"<div><b>{html.escape(req.get('display_id', req['id']))}</b> · Action: <code>{html.escape(req['action'])}</code>{suite_line}</div>"
        f"<div>Repo: <code>{html.escape(req['repo'])}</code> · Agent: <code>{html.escape(req['agent_id'])}</code></div>"
        f"<div>File: <code>{html.escape(req['target_path'])}</code></div>"
        f"<div style='font-size:12px;font-weight:bold;color:{badge_color};margin:4px 0'>{html.escape(badge_txt)}</div>"
        f"<div style='font-size:12px;color:#555;word-break:break-all'>"
        f"prev: <code>{html.escape(req['prev_sha256'])}</code><br>"
        f"target: <code>{html.escape(req['target_sha256'])}</code></div>"
        f"{tc_block}"
        f"<div style='font-size:12px;color:#555;margin-top:4px'>{sum_label}</div>"
        f"<pre style='background:#f6f6f6;padding:8px;overflow:auto'>{html.escape(req['diff_summary'])}</pre>"
        f"<form method='post' action='/approve' style='display:flex;gap:8px;flex-wrap:wrap'>"
        f"<input type='hidden' name='req_id' value='{html.escape(req['id'])}'>"
        f"<button name='mode' value='single' style='padding:8px 12px'>Approve Once</button>"
        f"{deleg_btn}"
        f"<input type='text' name='deny_reason' placeholder='Deny reason' style='padding:6px;flex:1;min-width:180px'>"
        f"<button name='mode' value='deny' style='padding:8px 12px;color:#b00'>Deny</button>"
        f"</form></div>"
    )


def _render_delegation_row(deleg: dict[str, Any], rev_set: set[str]) -> str:
    tail = (
        " <b>[REVOKED]</b>"
        if deleg["id"] in rev_set
        else f" <form method='post' action='/revoke' style='display:inline'>"
        f"<input type='hidden' name='id' value='{html.escape(deleg['id'])}'>"
        f"<button type='submit'>Revoke</button></form>"
    )
    return (
        f"<li><code>{html.escape(deleg['id'])}</code> · {html.escape(deleg['repo'])} · "
        f"{html.escape(deleg['action'])}{tail}</li>"
    )


def render_login(error: str = "") -> str:
    """Render the standalone login HTML page."""
    err_html = f"<p style='color:#c00'>{html.escape(error)}</p>" if error else ""
    return _fill_slots(_load_template("login.html"), {"APPROVER_ERROR": err_html})


def render_dashboard(
    store: ApproverStore,
    allowed_repos: frozenset[str],
    approver: str,
    banner: str = "",
    *,
    seal_match_fn: Callable[[str, str], bool],
) -> str:
    """Render the RBAC-scoped Approver dashboard HTML page."""
    pending = store.list_requests(allowed_repos, status="pending", limit=200)
    delegs, revoked = store.list_delegations(allowed_repos)
    rev_set = set(revoked)
    cards = [_render_pending_card(req, seal_match_fn=seal_match_fn) for req in pending]
    deleg_rows = [_render_delegation_row(d, rev_set) for d in delegs]
    boot_json = json.dumps({
        "approver": approver,
        "allowed_repos": sorted(allowed_repos),
        "is_admin": "*" in allowed_repos,
        "non_delegable_actions": sorted(NON_DELEGABLE_ACTIONS),
    }, ensure_ascii=False).replace("<", "\\u003c")
    return _fill_slots(_load_template("dashboard.html"), {
        "APPROVER_USER": html.escape(approver),
        "ALLOWED_REPOS": html.escape(", ".join(sorted(allowed_repos))),
        "PENDING_COUNT": str(len(cards)),
        "PENDING_CARDS": "".join(cards) or "<p>No pending requests.</p>",
        "DELEGATIONS_COUNT": str(len(deleg_rows)),
        "DELEGATIONS_LIST": "".join(deleg_rows) or "<li>None</li>",
        "KEYCHAINS_SECTION": _render_keychains_section(store, allowed_repos, banner),
        "BOOT_JSON": boot_json,
    })
