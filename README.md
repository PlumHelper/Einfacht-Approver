# Einfacht-Approver

Out-of-band Ed25519 approval service for [Einfacht](https://github.com/ArchivalEra/Einfacht).

## What it signs

Einfacht protects two things, and both end at one private key held by this service.

| Protected | Mechanism | Needs an approver signature to change |
|---|---|---|
| The official suite (`zreflect/`) | `SEAL.json` lists the sha256 of every file. Upstream releases are verified offline or via `gh attestation verify` against `SUITE.sig.jsonl` and pinned `(upstream_repo, upstream_workflow, upstream_ref)`. | Local source/branch changes via `suite.switch` (non-delegable). |
| The consumer repo's own files | `ANCHORS.json` pins `reflect-local/*.py`, policy JSONs such as `secrets.json`, `knobs.json`, the list of disabled gates, `questions/*.md` and the `PRINCIPLES.md` hash. | Any change to a pinned file (`seal.core`, `gate.off`, `principles.edit`, `question.*`). |

An agent that edits a sealed or anchored file gets a red gate. The gate turns green again only with a receipt signed by this service. Each receipt binds the `repo` name inside the signature, so a receipt issued for one repo is not valid in another.

The service stores requests and keys. It does not read your code and does not run inside the Einfacht gates; gates verify receipts offline against the public key pinned in `ANCHORS.json`.

## Install

Python 3.11 or newer. One dependency: `cryptography`.

```bash
git clone <this repository> && cd Einfacht-Approver
sudo pip install .
```

This provides the `einfacht-approver` command (`python3 -m approver` is equivalent). It is installed system-wide so that root can run it.

## Run

On POSIX, the service runs as `root`. Keys, the database and `admin.pass` are root-owned (`0700` / `0600`), so a process running as the agent's user cannot read the signing key or edit the approval rules:

```bash
sudo install -d -m 700 /etc/einfacht-approver

# 1. Write the owner passphrase as a PBKDF2 hash.
printf 'your passphrase' | einfacht-approver --hash-pass | sudo tee /etc/einfacht-approver/admin.pass >/dev/null
sudo chmod 600 /etc/einfacht-approver/admin.pass

# 2. Start. The first start creates signing_key.pem (mode 600) and signing_pub.pem in /var/lib/einfacht-approver (mode 700).
sudo einfacht-approver
```

`systemd/einfacht-approver.service` runs the same command as a unit. To keep state elsewhere, pass `--state-dir` and `--pass-file` (see Settings).

### Windows (`Administrator` / `SYSTEM` + NTFS ACL isolation)

On Windows (`os.name == "nt"`), POSIX `chmod(0o600)` does not isolate NTFS files across users. Run the Approver as an Administrator or `NT AUTHORITY\SYSTEM` Windows service, and run coding agents under a separate standard `Users` account:

- Default paths resolve automatically to `%ProgramData%\einfacht-approver\config` (`admin.pass`, `tls.crt`, `tls.key`) and `%ProgramData%\einfacht-approver\state` (`approver.db`, `signing_key.pem`, `pq_signing_key.pem`).
- Both on elevated startup and explicitly via `--harden-win-acl`, `einfacht-approver` isolates `state\`, `config\` (including `admin.pass`), keys, and SQLite files via `icacls` using language-neutral SIDs (`*S-1-5-18` `SYSTEM` and `*S-1-5-32-544` `BUILTIN\Administrators`), disabling inheritance (`/inheritance:r`) and stripping `*S-1-3-4` (`OWNER RIGHTS`), `*S-1-5-32-545` (`Users`), `*S-1-5-11` (`Authenticated Users`), `*S-1-1-0` (`Everyone`), plus any non-admin individual account SIDs.
- `--harden-win-acl` also publishes `signing_pub.pem` (and optional `pq_signing_pub.pem`) read-only to `Users` at `%ProgramData%\einfacht-approver\signing_pub.pem` so unprivileged agents can verify receipts offline without access to `config\` or `state\`.

```powershell
# In an elevated Administrator PowerShell:
pip install .
New-Item -ItemType Directory -Force "$env:ProgramData\einfacht-approver\config" | Out-Null
$hash = "your passphrase" | python -m approver --hash-pass
[IO.File]::WriteAllText("$env:ProgramData\einfacht-approver\config\admin.pass", "$hash`n")

# Generate keys on first run, then enforce SYSTEM + Administrators NTFS ACLs & publish signing_pub.pem:
Start-Process python -ArgumentList "-m","approver" -PassThru | Stop-Process   # or start once cleanly, then stop
python -m approver --harden-win-acl
python -m approver
```

Listens on `127.0.0.1:18443` (`--host`, `--port`). The Web UI is on the same address. Log in with the passphrase.

### admin.pass formats

One entry per line. Lines starting with `#` are ignored.

| Fields | Meaning |
|---|---|
| `<plaintext>` | Owner, all repos, plaintext secret. |
| `<salt>:<hash>` | Owner, all repos, PBKDF2 (output of `--hash-pass`). |
| `<name>:<repo1,repo2>:<plaintext>` | Scoped approver. |
| `<name>:<repo1,repo2>:<salt>:<hash>` | Scoped approver, PBKDF2. |

`*` as the repo list means every repo. Only a `*` identity can change keychains or issue tokens.

## Connect an Einfacht repo

The consumer repo needs the service URL and the public key.

```bash
curl -s http://127.0.0.1:18443/pubkey | python3 -c \
  "import sys,json; print(json.load(sys.stdin)['public_key_pem'], end='')" > approver_pub.pem

export EINFACHT_APPROVER_URL=http://127.0.0.1:18443
export EINFACHT_APPROVER_PUB=$PWD/approver_pub.pem   # PEM text or a file path

python3 zreflect/trust.py --init     # writes ANCHORS.json with this public key
```

Other ways to supply the key: install it at `/etc/einfacht-approver/signing_pub.pem` on POSIX or `%ProgramData%\einfacht-approver\signing_pub.pem` on Windows (`zreflect/trust.py` checks both automatically), or edit `PINNED_APPROVER_PUB` in `zreflect/trust.py` and reseal. The built-in default is the author's key and will not verify your receipts.

`ANCHORS.json["repo"]` is `<owner>/<repo>` taken from `origin` (the directory name if there is no remote). It must match a repo in the approver's keychain.

## Approval loop

After editing a pinned file the gate reports `approval.receipt_required`. Gates never contact the service. Use the three steps:

```bash
python3 zreflect/trust.py --submit   # files requests; exit code 1 while pending is normal
# approve out of band (see below)
python3 zreflect/trust.py --sync     # downloads receipts into <git-common-dir>/einfacht-receipt.json, verifies locally and advances ANCHORS.json
python3 zreflect/registry.py --run commit
```

Approve in the Web UI, or over HTTP:

```bash
# list pending
curl -s -H 'X-Approver-Pass: <passphrase or token>' http://127.0.0.1:18443/api/pending

# approve (modes: single, delegate_30m, deny)
curl -s -X POST -H 'X-Approver-Pass: <passphrase or token>' -H 'Content-Type: application/json' \
  -d '{"req_id":"req-...","mode":"single"}' http://127.0.0.1:18443/api/decide

# deny with a reason
curl -s -X POST -H 'X-Approver-Pass: <passphrase or token>' -H 'Content-Type: application/json' \
  -d '{"req_id":"req-...","mode":"deny","deny_reason":"not reviewed"}' http://127.0.0.1:18443/api/decide
```

- `Authorization: Bearer <token>` works in place of `X-Approver-Pass`.
- `delegate_30m` approves the request and any later request with the same repo and action for 30 minutes. It is refused for `key.rotate` and `suite.switch`.
- A denied target is refused again for 2 minutes (`approval.request_rejected_duplicate`).
- Pending requests are immutable once submitted until explicitly approved, denied, or withdrawn (`POST /api/withdraw`).

Other endpoints: `POST /api/decide-batch`, `POST /api/withdraw`, `POST /api/revoke`, `GET /receipts?repo=`, `GET /revocations`, `GET /pubkey`.

## Tokens for agents

An approver session that should act on a few repos gets a token bound to those repos. Decisions on any other repo are rejected.

```bash
sudo einfacht-approver --issue-thread-token <THREAD_ID> --repos org/repo-a,org/repo-b   # prints ef-tok-...

sudo einfacht-approver --list-keychains
sudo einfacht-approver --bind-keychain <THREAD_ID> org/repo-c   # add more repos
```

Keychains can also be edited in the Web UI (admin only). Tokens are shown to admins only.

## TLS

Optional second listener, off by default.

```bash
sudo einfacht-approver --tls-port 18444   # reads /etc/einfacht-approver/tls.crt and tls.key
```

Binds `127.0.0.1` unless `--tls-host` is set. Session cookies carry `Secure` on this listener.

## Settings

| Flag | Environment | POSIX Default | Windows Default |
|---|---|---|---|
| `--host` / `--port` | `APPROVER_HOST` / `APPROVER_PORT` | `127.0.0.1` / `18443` | `127.0.0.1` / `18443` |
| `--tls-host` / `--tls-port` | `APPROVER_TLS_HOST` / `APPROVER_TLS_PORT` | `127.0.0.1` / `0` (off) | `127.0.0.1` / `0` (off) |
| `--tls-cert` / `--tls-key` | `APPROVER_TLS_CERT` / `APPROVER_TLS_KEY` | `/etc/einfacht-approver/tls.{crt,key}` | `%ProgramData%\einfacht-approver\config\tls.{crt,key}` |
| `--state-dir` | `APPROVER_STATE_DIR` | `/var/lib/einfacht-approver` | `%ProgramData%\einfacht-approver\state` |
| `--pass-file` | `APPROVER_PASS_FILE` | `/etc/einfacht-approver/admin.pass` | `%ProgramData%\einfacht-approver\config\admin.pass` |
| `--pub-dir` | `APPROVER_PUB_DIR` | `/etc/einfacht-approver` | `%ProgramData%\einfacht-approver` |

State directory contents: `approver.db` (SQLite, WAL), `signing_key.pem`, `signing_pub.pem` (and optional `pq_signing_key.pem` / `pq_signing_pub.pem`). Back up `signing_key.pem`; losing it means re-anchoring every consumer repo with a new public key. `systemd/einfacht-approver.service` is a unit file for a root install; on Windows use `--harden-win-acl` to enforce `SYSTEM` + `Administrators` NTFS ACL isolation.

## Keep it separate

Do not install this service into the Einfacht repo it approves. If an agent can read `signing_key.pem` or write `admin.pass`, the approval means nothing; that is why the service runs as `root` on POSIX or `SYSTEM` / Administrator with NTFS ACL isolation on Windows, while agents run unprivileged.

## Test

```bash
python3 -m unittest discover -s tests -v
ruff check .
mypy approver --check-untyped-defs --ignore-missing-imports
```

Tests verify `EINFACHT_ROOT` sibling fleet integration and live `icacls` NTFS ACL isolation (`tests/test_windows_acl.py`) across `ubuntu-latest`, `macos-latest`, and `windows-latest` on Python 3.11.

## License

[MPL-2.0](LICENSE).
