# Optional governed agent integration (proposal only)

Status: **proposal-only design**. This document defines a non-authoritative
interface for external clients such as Jophiel and Olamot. No implementation or
mandatory dependency is added. `admind` remains standalone and every privileged
command still requires a fresh physical FIDO2 touch.

## Principles

- **Proposal, not execution.** External clients submit a proposed command for a
  human to review. A proposal is never an approval, credential, nonce, or broker
  request.
- **Human hardware authorization.** The only execution path remains the human
  invoking `admin COMMAND [ARG ...]` (or the optional GNOME surface) and touching
  an enrolled FIDO2 key. The broker continues to bind and verify exact `argv`,
  `cwd`, environment, UID, host, nonce, expiry, and active credential.
- **Standalone by default.** `admind` does not require Jophiel, Olamot, a network
  service, or any governance daemon to approve, advertise, or execute a command.
  If all external services are absent, the existing terminal flow works unchanged.
- **Fail closed, never elevate.** External clients cannot trigger a broker request,
  mint an approval, widen process scope, or bypass touch. An unavailable governance
  service can only mark a proposal unavailable/rejected; it never falls through to
  unattended elevation.
- **Exact display.** Any proposal shown to a human shows the full executable path,
  arguments without truncation, cwd, environment overrides, and process-tree scope
  copied from the proposal envelope. The human still runs/approves the exact
  command through `admin`; the broker independently re-displays and verifies it.

## Proposal-only interface

A local, optional proposal file or Unix-domain socket accepts JSON envelopes from
registered local clients. Delivery is best-effort and has no execution capability.

```json
{
  "version": 1,
  "proposal_id": "opaque-unique-id",
  "client": "jophiel",
  "created_at": "2026-12-30T12:00:00Z",
  "expires_at": "2026-12-30T12:05:00Z",
  "cwd": "/home/alice/project",
  "argv": ["/usr/bin/systemctl", "restart", "sshd"],
  "env_overrides": {"LANG": "C.UTF-8"},
  "reason": "Apply approved service change",
  "governance": {
    "policy_decision": "allow",
    "decision_id": "optional-external-id"
  }
}
```

Fields and rules:

- `client` identifies Jophiel, Olamot, or another local producer for display/audit
  only; it is never trusted as an approver.
- `governance.policy_decision` is optional advisory metadata (`allow`, `deny`,
  `unavailable`). `allow` is not authorization; `deny` or `unavailable` causes the
  proposal to be shown as blocked/not actionable, and no execution occurs.
- Proposals are immutable; corrections create a new `proposal_id`. The human-facing
  surface and `admin` prompt show the exact bytes the broker will receive.
- The CLI/broker does not accept proposal ids as approvals and does not auto-open a
  touch prompt on behalf of a client. The human explicitly chooses to run `admin`
  with the reviewed command (or explicitly starts the optional GNOME flow and still
  touches the key).
- Proposal retention/audit is limited to redacted metadata; no keys, PINs, recovery
  keys, credential ids, or secrets are included.

## Approval sequence

```mermaid
sequenceDiagram
    participant Client as Jophiel / Olamot
    participant Proposal as Local proposal surface
    participant Human as Human operator
    participant Admin as admin CLI + broker
    participant Key as Physical FIDO2 key

    Client->>Proposal: Submit immutable command proposal
    Proposal-->>Human: Show exact argv, cwd, env, scope, reason
    Human->>Admin: Run `admin ...` (or explicitly open GNOME prompt)
    Admin->>Admin: Resolve executable and request broker challenge
    Admin-->>Human: Show exact command and expiry
    Human->>Key: Touch enrolled key
    Key-->>Admin: Signed assertion
    Admin->>Admin: Broker verifies binding, nonce, expiry, registry
    Admin->>Admin: Execute one process tree and stream terminal I/O
    Admin-->>Client: Optional redacted result/exit metadata only
```

The optional result notification is informational; execution authority ends with the
process tree and no client can replay an approval.

## Cancellation sequence

```mermaid
sequenceDiagram
    participant Client as Jophiel / Olamot
    participant Proposal as Proposal surface
    participant Human as Human operator
    participant Admin as admin CLI + broker

    Client->>Proposal: Submit proposal
    Client->>Proposal: Withdraw proposal (or expires_at passes)
    Proposal-->>Human: Mark withdrawn/expired; remove actionable view
    Human--xAdmin: Does not invoke / cancels touch prompt
    Admin->>Admin: No assertion consumed; nothing executed
    Note over Admin: If a command was already authorized, withdrawal cannot undo<br/>the running process tree; disconnect/exit cleanup still applies.
```

Human cancellation at the terminal, GNOME window, key touch prompt, or timeout
also results in denial with no execution. A client cannot cancel an already
authorized and running command by mutating a proposal.

## Unavailable governance services

```mermaid
sequenceDiagram
    participant Client as Jophiel / Olamot
    participant Governor as External governance (optional)
    participant Proposal as Proposal surface
    participant Human as Human operator
    participant Admin as admin CLI + broker

    Client->>Governor: Optional policy evaluation
    Governor--xClient: Timeout / unavailable
    Client->>Proposal: Submit proposal marked governance=unavailable
    Proposal-->>Human: Show blocked/unavailable (not actionable as approved)
    Human->>Admin: Standalone `admin` flow remains available if human chooses
    Admin->>Admin: Broker requires local challenge + physical touch; no network call
```

`admind` itself never calls the governance service, so the broker and recovery
paths stay available offline. A deployment can choose to hide governance-blocked
proposals from its UI, but must not convert an unavailable decision into an
automatic `allow` or bypass touch. If a local proposal spool is unavailable, clients
can still print/copy the exact command for the human to run manually.

## Operator controls and non-goals

- Operator can disable proposal intake entirely, restrict allowed local clients, and
  purge pending proposals; disabling the optional interface never affects `admin`.
- No unattended elevation, remote approval, reusable tokens, agent-held keys,
  command allowlist bypass, or mandatory external identity/governance service.
- Jophiel and Olamot are treated as untrusted local requesters: they can propose and
  display, but cannot approve, execute, or alter an already-issued broker challenge.
- Any future implementation requires owner approval, threat-model review for the
  local IPC surface, and regression tests proving unavailable/degraded services
  cannot elevate or disable the standalone flow.
