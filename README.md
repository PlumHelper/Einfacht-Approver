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

The service runs as root. Keys, the database and `admin.pass` are root-owned, so a process running as the agent's user cannot read the signing key or edit the approval rules.

```bash
sudo install -d -m 700 /etc/einfacht-approver

# 1. Write the owner passphrase as a PBKDF2 hash.
printf 'your passphrase' | einfacht-approver --hash-pass | sudo tee /etc/einfacht-approver/admin.pass >/dev/null
sudo chmod 600 /etc/einfacht-approver/admin.pass

# 2. Start. The first start creates signing_key.pem (mode 600) and signing_pub.pem in /var/lib/einfacht-approver (mode 700).
sudo einfacht-approver
```

`systemd/einfacht-approver.service` runs the same command as a unit. To keep state elsewhere, pass `--state-dir` and `--pass-file` (see Settings).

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

Other ways to supply the key: install it at `/etc/einfacht-approver/signing_pub.pem`, or edit `PINNED_APPROVER_PUB` in `zreflect/trust.py` and reseal. The built-in default is the author's key and will not verify your receipts.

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
- Submitting a new version of a pending request supersedes the old one.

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

| Flag | Environment | Default |
|---|---|---|
| `--host` / `--port` | `APPROVER_HOST` / `APPROVER_PORT` | `127.0.0.1` / `18443` |
| `--tls-host` / `--tls-port` | `APPROVER_TLS_HOST` / `APPROVER_TLS_PORT` | `127.0.0.1` / `0` (off) |
| `--tls-cert` / `--tls-key` | `APPROVER_TLS_CERT` / `APPROVER_TLS_KEY` | `/etc/einfacht-approver/tls.{crt,key}` |
| `--state-dir` | `APPROVER_STATE_DIR` | `/var/lib/einfacht-approver` |
| `--pass-file` | `APPROVER_PASS_FILE` | `/etc/einfacht-approver/admin.pass` |

State directory contents: `approver.db` (SQLite, WAL), `signing_key.pem`, `signing_pub.pem`. Back up `signing_key.pem`; losing it means re-anchoring every consumer repo with a new public key. `systemd/einfacht-approver.service` is a unit file for a root install.

## Keep it separate

Do not install this service into the Einfacht repo it approves. If an agent can read `signing_key.pem` or write `admin.pass`, the approval means nothing; that is why the service runs as root.

## Test

```bash
python3 -m unittest discover -s tests
ruff check .
```

Some tests read a checkout of Einfacht from a sibling directory or from `EINFACHT_ROOT`. Verified on Python 3.11 and 3.13.

## License

[MPL-2.0](LICENSE).
