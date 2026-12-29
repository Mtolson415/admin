# Security model

The launcher is a convenience command. Anyone can invoke su and sudo
directly. A compromised desktop can replace a user-controlled launcher,
change arguments or prompt for an unexpected touch. A key does not display
or sign the intended command for human inspection. Touch alone does not
identify the person holding the device. Prefer PIN or built-in verification.

## Scope of the experimental policy

* The configured account must authenticate through pam_u2f for the su and
  sudo auth stacks. Failure stops that stack. Other accounts retain their
  existing rules. A sudoers drop-in requests a zero timestamp timeout.
  Review NOPASSWD, alternate sudo policies, privileged groups and other
  authorization paths independently. The tool cannot enforce prompts when
  PAM is skipped. A privileged shell can run multiple commands.
* PAM account checks deny root and the administrator on installed services
  listed in setup.py. SSH requires UsePAM yes. Unlisted services, SSH without
  PAM, rescue boot, existing sessions and later installed services are outside
  coverage. The root identity and account passwords are not deleted or locked.
  Normal login and disk unlock are not converted to FIDO2.
* su must still be able to start a shell. A key holder can also use su
  interactively. This is not a command-only account. Setting nologin can
  break elevation.
* Only use stock, regular Fedora PAM files in a disposable VM. No concurrent
  edits. Rollback handles caught exceptions and an unconfirmed 180-second
  prompt while the process runs. Power loss, a killed process, disk errors
  and failed restores require manual recovery. Restore can replace edits
  made after installation. Preserve the VM snapshot and separate root console.

## Release gates

Before production use, test on enforcing Fedora with both physical keys in
each supported mode. Check wrong PIN, unsupported verification, cancellation,
unplugged keys, two successive elevations, direct console, graphical and SSH
logins, reboot, SELinux labels, expired confirmation and offline recovery.
Verify a failed apply leaves the original policy intact. Test alternate login
paths and existing sudo grants. Do not assume successful unit tests establish
system-wide passwordless enforcement.

Report vulnerabilities privately to the maintainer. Never include key mappings,
PINs or recovery secrets in public issues.
