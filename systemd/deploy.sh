#!/usr/bin/env bash
# Deploy the approver from a git commit into a root-owned directory.
#
# One-time install (this repo copy is NOT what runs; editing it later changes nothing):
#   sudo install -m 0755 -o root -g root systemd/deploy.sh /usr/local/sbin/einfacht-approver-deploy
# Every deployment (the only human step):
#   sudo einfacht-approver-deploy [commit]      # default: HEAD of the repo
#
# Guarantees:
#   * code comes from the committed tree of <commit>, never the working tree;
#   * git runs as your login user (never as root), root only unpacks a plain tar;
#   * the diff shown is `diff -ruN <live dir> <staged dir>`, i.e. exactly what will change on disk;
#   * you must type the commit's short hash to proceed; a failed health check rolls back.
set -euo pipefail
umask 022

[ "$(id -u)" -eq 0 ] || { echo "run via sudo" >&2; exit 1; }
DEV_USER="${SUDO_USER:?run via sudo from your login user}"
REPO="${EINFACHT_APPROVER_REPO:-/mnt/hdd/t3code-projects/Einfacht-approve-individual}"
LIVE=/opt/einfacht-approver
UNIT=einfacht-approver
HEALTH=http://127.0.0.1:18443/pubkey

as_dev() { runuser -u "$DEV_USER" -- "$@"; }
die() { echo "deploy: $*" >&2; exit 1; }

NEW="$(as_dev git -C "$REPO" rev-parse --verify "${1:-HEAD}^{commit}")" || die "bad commit"
OLD=""; [ -f "$LIVE/.deployed-commit" ] && OLD="$(cat "$LIVE/.deployed-commit")"
[ "$OLD" = "$NEW" ] && { echo "already deployed: $NEW"; exit 0; }

STAGE="$(mktemp -d /opt/.einfacht-approver.XXXXXX)"
EMPTY="$(mktemp -d)"
trap 'rm -rf "$STAGE" "$EMPTY"' EXIT

as_dev git -C "$REPO" archive --format=tar "$NEW" approver pyproject.toml \
  | tar -x -C "$STAGE" --no-same-owner --no-same-permissions
[ -z "$(find "$STAGE" ! -type f ! -type d -print -quit)" ] || die "archive contains links or special files"
find "$STAGE" -name __pycache__ -prune -exec rm -rf {} +

BASE="$EMPTY"; [ -d "$LIVE" ] && BASE="$LIVE"
echo "== live:   ${OLD:-<none>}"
echo "== target: $NEW"
if [ -n "$OLD" ]; then as_dev git -C "$REPO" log --oneline "$OLD..$NEW" 2>/dev/null || true; fi
echo "== diff (live -> target) =="
diff -ruN "$BASE" "$STAGE" | sed "s#$STAGE#target#g" || true
echo "== end of diff =="

read -r -p "type ${NEW:0:8} to deploy: " ANSWER </dev/tty
[ "$ANSWER" = "${NEW:0:8}" ] || die "aborted"

chown -R root:root "$STAGE"
find "$STAGE" -type d -exec chmod 755 {} +
find "$STAGE" -type f -exec chmod 644 {} +
echo "$NEW" > "$STAGE/.deployed-commit"

rm -rf "$LIVE.prev"
[ -d "$LIVE" ] && mv "$LIVE" "$LIVE.prev"
mv "$STAGE" "$LIVE"
trap 'rm -rf "$EMPTY"' EXIT

systemctl restart "$UNIT"
for _ in $(seq 1 10); do
  sleep 1
  curl -fsS -m 2 "$HEALTH" >/dev/null && { echo "deployed $NEW"; exit 0; }
done

echo "health check failed; rolling back" >&2
rm -rf "$LIVE.failed"; mv "$LIVE" "$LIVE.failed"
[ -d "$LIVE.prev" ] && mv "$LIVE.prev" "$LIVE" && systemctl restart "$UNIT"
exit 1
