[![admin — Linux command launcher by Michael Tolson. View source](docs/mt-dark.svg)](./admin)

[Quick start](#use-an-existing-administrator) · [Fedora lab](#fedora-lab-setup) · [Release gates](SECURITY.md#release-gates) · [Development](#development)

# admin

**Keep your daily account out of privileged groups.** Run an individual command through a dedicated administrator using the host’s existing `su` and `sudo` policies.

> [!WARNING]
> **0.1.0 preview** · The optional Fedora provisioner is experimental and has not passed live hardware or lockout testing. You can use the launcher without it.

## How a command runs

| Step | What happens |
| --- | --- |
| `admin` | Selects the dedicated account and passes the command and its arguments unchanged. |
| `su --pty` | Switches to that account in a separate terminal session. |
| `sudo -k` | Ignores cached credentials and checks the administrator’s policy before running the command. |

The host’s PAM configuration determines whether you need a hardware key. If both steps require a touch, expect two prompts.

## Use an existing administrator

Inspect the script, then run it from the checkout. Replace aliceadmin with
your dedicated account. Start with a harmless identity check.

```sh
./admin --version
env ADMIN_USER=aliceadmin ./admin /usr/bin/id -u
```

A successful elevation prints 0. For a system install, copy the reviewed
launcher from a trusted checkout as root with
`install -m 0755 admin /usr/local/bin/admin`. Put the account name on a
single newline-terminated line in a root-owned /etc/admin-user file or set
ADMIN_USER in your shell. The environment takes precedence.
Check for a same-name shell function or alias before using the bare command.

```sh
admin /usr/bin/systemctl status sshd
```

Use Bash, Zsh or Fish with Linux util-linux su and sudo. The administrator
must have a usable shell and sudo permissions. Keep the daily account out of
privileged groups. A PTY can
change buffering and line endings. Use an interactive terminal.

To uninstall, remove only the installed launcher and any manually created
configuration file. Restore provisioned policy first if applicable.

## Fedora lab setup

Read [SECURITY.md](SECURITY.md) first. Use a disposable Fedora VM with USB
passthrough, snapshot, separate recovery console and an existing local wheel
administrator. Install pam-u2f, pamu2fcfg, pamtester, sudo and restorecon.
Review the PAM files and sudoers first. Run the preview without privileges.

```sh
python3 -I setup.py plan --user aliceadmin --mode pin
```

| Mode | Key requirement |
| --- | --- |
| touch | Physical presence only |
| pin (default) | Presence and key PIN |
| uv | Presence and built-in user verification, such as biometrics |

Use two distinct compatible keys. Connect only the requested device for each
enrollment and test. The script cannot prove two registrations came from
different physical devices. From a trusted root console in the VM, run
`python3 -I setup.py apply --user aliceadmin --mode pin`.
It saves original PAM files in /var/lib/admin-fido, tests each registration
with pamtester and installs the selected policy. Existing direct pam_u2f
rules in su or sudo cause a refusal.

Before typing KEEP, use a second terminal to verify each key independently,
failure without a key, and denied direct logins. If time expires, let it
restore and review the results. To restore manually from the recovery
console run `python3 -I setup.py restore`. Review and archive the retained
backup outside the state directory before another attempt.

## Development

Run `python3 -B tests.py`. The suite uses simulated su and sudo, temporary
files and policy checks. CI installs all three caller shells. Hardware
validation is separate. See [release gates](SECURITY.md#release-gates).

---

**MT.**  ·  [Michael Tolson](https://miketolson.com/)  ·  [GitHub](https://github.com/Mtolson415)  ·  MIT licensed.
