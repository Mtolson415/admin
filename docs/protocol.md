# admind protocol v1

Broker and client exchange UTF-8 JSON objects, one per line, over a Unix stream
socket. Default path: `/run/admind/sock` (the client accepts `ADMIND_SOCKET` as an
override for tests and development). The socket is mode `0600`, owned by the single
allowed requester UID; the broker additionally requires `SO_PEERCRED` to equal
`request_uid` in `/etc/admind/config.json`.

Line limit: 1 MiB. JSON is encoded with sorted keys and compact separators whenever
bytes are signed; non-canonical transport JSON is still accepted for parsing as long
as semantic validation passes and any signature covers the canonical form.

## Constants

```
VERSION = 1
RP_ID = "admind.local"
ORIGIN = "https://admind.local"
```

## Canonical request

The broker builds this object; the client verifies it matches the original begin
message plus broker-assigned fields.

```
{
  "v": 1,
  "action": "exec",
  "argv": ["/usr/bin/id", "-u"],
  "cwd": "/home/alice",
  "env": {"LANG": "C.UTF-8", "TERM": "xterm-256color"},
  "tty": false,
  "uid": 1000,
  "host_id": "<machine-id>",
  "nonce": "<16 random bytes, base64url unpadded>",
  "issued": 1767000000,
  "expiry": 1767000060
}
```

- `argv[0]` must be an absolute path to an executable regular file. No argument may
  contain NUL. `argv` is at most 4096 entries; the canonical request is at most 64 KiB.
- `cwd` must be an absolute existing directory.
- `env` may only contain `TERM`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TZ`, with restricted
  values. The broker adds a fixed base environment (`PATH=/usr/sbin:/usr/bin:/sbin:/bin`,
  `HOME=/root`, `USER=root`, `LOGNAME=root`, `SHELL=/bin/sh`).
- `tty` requests PTY allocation. The broker enforces that a PTY request has sane
  `rows`/`cols` (default 24x80).
- `issued`/`expiry`: integer Unix seconds. Default TTL 60 seconds. `expiry < now` is
  rejected; nonces are single use and remembered at least until expiry.

Canonical form: `json.dumps(obj, sort_keys=True, separators=(",", ":"),
ensure_ascii=True)` encoded ASCII.

```
request_hash = SHA-256(b"admind-request-v1\n" + canonical_request)
challenge    = base64url_unpadded(request_hash)
client_data  = canonical_json({
                   "challenge": challenge,
                   "origin": "https://admind.local",
                   "type": "admind.exec",
                   "v": 1
               })
client_data_hash = SHA-256(client_data)
```

## Assertion

A FIDO2 `getAssertion` using a discoverable credential for RP ID `admind.local`, with
no allow list and no user verification. `credential_id` is returned by the
authenticator.

```
authenticator_data = SHA-256("admind.local") || flags || sign_count_be32
```

`flags & 0x01` (user present) must be set; other flags are not required. The signature
is an ES256 (ECDSA P-256, SHA-256, ASN.1 DER) signature over
`authenticator_data || client_data_hash`. The public key is stored in the registry as
`{"kty":"EC","crv":"P-256","x":"<b64url>","y":"<b64url>"}`.

## Messages

### Client to broker

| Type | Fields | Notes |
| --- | --- | --- |
| `begin` | `v`, `action:"exec"`, `argv`, `cwd`, `env`, `tty`, optional `rows`, `cols` | Requests a challenge. |
| `assertion` | `credential_id`, `authenticator_data`, `signature` (all base64url unpadded) | Answer to a challenge. |
| `input` | `data` (base64url) | Stdin bytes after `started`. |
| `eof` | — | No more stdin (pipe mode). |
| `winsize` | `rows`, `cols` | Terminal size change (TTY mode). |

### Broker to client

| Type | Fields | Notes |
| --- | --- | --- |
| `challenge` | `v`, `request` (canonical request), `challenge`, `rp_id` | Then wait for one `assertion` until TTL. |
| `started` | `pid`, `tty` | Execution authorized; output follows. |
| `output` | `stream` (`stdout`, `stderr`, or `tty`), `data` (base64url) | Zero or more frames. |
| `exit` | `code`, optional `signal` | End of the invocation. `code` is 128+signal when signaled. |
| `error` | `code`, `message` | Terminal; connection closes. |

Error codes: `bad_request`, `too_large`, `wrong_user`, `unknown_action`,
`no_credentials`, `expired`, `replayed`, `unknown_credential`, `revoked`,
`bad_signature`, `bad_assertion`, `exec_failed`, `busy`, `rate_limited`,
`internal_error`.

The broker caps concurrent connections (`max_connections`, default 16) and challenge
requests per rolling minute (`challenges_per_minute`, default 60; `0` disables). Audit
records rotate by size (`audit_max_bytes`, default 10 MiB; `audit_backups`, default 5).

## Example

```
C: {"type":"begin","v":1,"action":"exec","argv":["/usr/bin/id","-u"],"cwd":"/home/alice","env":{},"tty":false}
S: {"type":"challenge","v":1,"request":{"action":"exec","argv":["/usr/bin/id","-u"],...,"nonce":"...","issued":1767000000,"expiry":1767000060},"challenge":"...","rp_id":"admind.local"}
C: {"type":"assertion","credential_id":"...","authenticator_data":"...","signature":"..."}
S: {"type":"started","pid":4242,"tty":false}
S: {"type":"output","stream":"stdout","data":"MTAwMAo"}
S: {"type":"exit","code":0}
```

## Audit events

One JSON object per line in `/var/log/admind/audit.jsonl`:

- `request.denied` — `code`, `uid`, optional `argv`/`nonce`
- `exec.allowed` — `credential_id`, `label`, `argv`, `cwd`, `env`, `tty`, `nonce`, `pid`
- `exec.exit` — `pid`, `argv`, `code`, optional `signal`
- `exec.error` — `argv`, `message`
- `key.enroll`, `key.revoke`, `key.list` — credential metadata (never private material)
- `recovery.event` — action taken with the recovery key

Every event carries `ts` (UTC ISO 8601) and `event`.
