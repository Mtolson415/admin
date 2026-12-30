# GNOME command-approval flow (design only)

Status: **design mockup only**. This is not implemented. `admind` remains standalone
and usable from a terminal; GNOME is an optional local display client, never an
authority. Physical FIDO2 touch remains the only approval.

## Design constraints

- The prompt displays the exact `argv` arguments, resolved executable path,
  working directory, allowlisted environment overrides, requester, expiry, and
  process-tree scope from the broker challenge.
- The GNOME window can only show the request and ask the user to touch a key. A
  GUI click or keyboard activation **cannot** authorize execution; only a valid
  FIDO2 assertion with user presence authorizes it, and the broker still verifies
  nonce, expiry, host, UID, command, cwd, and environment.
- Closing, dismissing, or failing to display the GUI never approves a request and
  never starts execution.
- Terminal commands keep their TTY/pipe I/O and PTY window-size behavior. The GUI
  is only an approval surface; commands still run in the invoking terminal.
- The existing CLI flow remains the fallback and primary interface. If no
  desktop session, D-Bus, or notification service is available, the CLI behaves
  exactly as today.

## Approval surface mockup

```
+----------------------------------------------------------------------+
|  admind command approval                                      [Expires 00:42] |
|                                                                      |
|  Requester: alice (uid 1000)        Host: 0123456789abcdef          |
|  Working directory: /home/alice                                     |
|  Command: /usr/bin/systemctl restart sshd                            |
|                                                                      |
|  Exact arguments (scrollable; wrap off for clarity):                |
|  +----------------------------------------------------------------+  |
|  | #0  /usr/bin/systemctl                                        |  |
|  | #1  restart                                                   |  |
|  | #2  sshd                                                      |  |
|  +----------------------------------------------------------------+  |
|                                                                      |
|  Environment overrides:                                              |
|    LANG=C.UTF-8                                                      |
|    TERM=xterm-256color                                               |
|                                                                      |
|  Process-tree scope: this invocation and descendants in its kernel   |
|  session; remaining processes are terminated when it exits or the    |
|  client disconnects. Interactive tools keep their terminal (PTY).    |
|                                                                      |
|  [ Touch enrolled key to approve ]   [ Cancel (Esc) ]                |
|                                                                      |
|  No mouse or keyboard button can approve without a valid key touch.  |
+----------------------------------------------------------------------+
```

For long arguments, the arguments pane scrolls horizontally/vertically with full
untruncated text available through keyboard selection and copy; the summary never
shortens or hides a dangerous argument behind an ellipsis. Environment overrides are
listed one per line with values, not just variable names. Interactive/TTY requests
show a `Terminal (PTY)` badge and the terminal that will receive I/O.

## Sequence

```mermaid
sequenceDiagram
    participant Terminal as admin CLI / terminal
    participant Broker as admind broker
    participant GUI as GNOME approval window
    participant Key as Physical FIDO2 key

    Terminal->>Broker: Request challenge (exact argv, cwd, env, tty)
    Broker-->>Terminal: Canonical challenge + expiry
    Terminal->>GUI: Show exact request (local display only)
    GUI->>Terminal: User selects "Touch key" (no authorization yet)
    Terminal->>Key: Request getAssertion (user presence)
    alt valid touch before expiry
        Key-->>Terminal: Signed assertion
        Terminal->>Broker: Assertion + nonce
        Broker->>Broker: Verify binding, nonce, expiry, registry
        Broker-->>Terminal: Approved; execute process tree and stream PTY
    else cancel / close / timeout / wrong key
        Key-->>Terminal: No assertion or failure
        Terminal->>Broker: No valid assertion (or expiry)
        Broker-->>Terminal: Denied; nothing executed
    end
```

## Mock flows

### 1. Normal approval with terminal preserved

1. User runs `admin /usr/bin/systemctl status sshd` in a terminal.
2. CLI gets a challenge from the broker and opens the GNOME approval window on the
   user's session; the terminal also prints the same exact command/cwd/env/TTL.
3. User reviews and presses `Touch key` (or simply touches the key as prompted).
4. User touches the physical key. CLI sends the assertion; broker verifies and runs
   the command as one process tree with output relayed back to the terminal.
5. If the command is interactive, the terminal receives the PTY; closing the GUI
   does not close the terminal session.

### 2. Cancellation (keyboard or window)

- User presses `Esc`, activates **Cancel**, or closes the window. No assertion is
  sent; CLI exits with a denial and the broker executes nothing.
- If a touch was in flight, the CLI/broker still requires expiry or assertion
  validation; canceling the window cannot create approval.

### 3. Timeout

- Countdown reflects the broker's short expiry (60 seconds by default). At
  expiry the window closes, the CLI reports `expired`, and the broker rejects any
  late assertion. No partial execution or retry with a reused nonce occurs.

### 4. Long arguments and sensitive values

- A command with hundreds of arguments or a very long path shows full arguments in
  the scrollable list, with positional indices and exact quoting preserved.
- Allowlisted environment overrides show full values; no secret values should be
  passed in allowlisted env variables, and the UI never logs or stores them.
- Screen reader and keyboard focus reach every argument row and both actions.

### 5. Wrong/unplugged key or unavailable authorization

- Wrong key, unplugged key, denied touch, or touch timeout returns denial. The GUI
  shows a non-secret error and closes; it does not offer a password, click-through,
  or touch-less retry.
- If GNOME/D-Bus/notification service is unavailable, the CLI prompt still works.
  If the desktop session disappears during approval, the pending request is
  canceled/expired; no unattended elevation occurs.

### 6. Interactive command and process-tree scope

- Commands marked TTY show their terminal badge. The command runs in the invoking
  terminal's PTY with window-size forwarding.
- Only the single invocation and descendants in its kernel session are covered.
  When the main process exits or the client disconnects, remaining session
  processes are terminated; the GUI does not extend the scope.

## Accessibility and keyboard navigation

- Initial focus lands on the read-only command summary; `Tab`/`Shift+Tab` move
  through the argument list, environment list, **Touch key** guidance, and Cancel.
- Arrow keys/PageUp/PageDown scroll long argument and environment panes; `Ctrl+C`
  copies selected argument text exactly.
- `Esc` cancels from anywhere; Enter activates focused button. Activating **Touch
  key** only starts/continues the physical touch prompt; it never submits an
  approval by itself.
- Visible focus rings, high-contrast text, scalable fonts, no color-only status,
  accessible names/descriptions for screen readers, and localized countdown text
  are required. Motion/animations must respect reduced-motion settings.
- The window is non-modal to the terminal but cannot approve or block the CLI's
  safe refusal when closed. The same exact fields are always mirrored in the
  terminal so keyboard-only and non-GNOME sessions retain full control.

## Out of scope

No GNOME extension, D-Bus service, policy prompt, or code change is proposed here.
Any implementation requires owner approval, a separate threat model for the desktop
client, and verification that GUI compromise still cannot substitute a command or
authorize without physical touch.
