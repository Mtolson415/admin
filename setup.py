#!/usr/bin/python3 -I
"""Experimental Fedora provisioning. Never called by the launcher."""
import argparse
import os
from pathlib import Path
import pwd
import re
import shutil
import subprocess
import tempfile

STATE = Path('/var/lib/admin-fido')
PAM = Path('/etc/pam.d')
KEYS = Path('/etc/security/admin-fido.keys')
RULE = Path('/etc/sudoers.d/99-admin-fido')
USER = Path('/etc/admin-user')
CHECK = PAM / 'admin-fido-check'
MODES = {'touch': (0, 0), 'pin': (1, 0), 'uv': (0, 1)}
LOGINS = ('login', 'sshd', 'gdm-password', 'gdm-fingerprint', 'gdm-smartcard',
          'gdm-autologin', 'sddm', 'sddm-autologin', 'lightdm', 'lightdm-autologin')


def run(*args, **opts):
    return subprocess.run(args, check=True, text=True, **opts)


def auth(user, mode, path=KEYS):
    pin, uv = MODES[mode]
    return (f'pam_u2f.so authfile={path} origin=pam://admin-{user} cue '
            f'userpresence=1 pinverification={pin} userverification={uv}')


def policy(user, mode, files):
    if not re.fullmatch('[a-z_][a-z0-9_-]{0,30}', user) or user == 'root':
        raise ValueError('Invalid administrator')
    changes = {USER: user + '\n', RULE: f'Defaults:{user} timestamp_timeout=0\n'}
    for name, old in files.items():
        if name in ('su', 'sudo'):
            if 'pam_u2f.so' in old or 'admin-fido' in old:
                raise ValueError('Existing custom authentication requires manual review')
            rules = (f'auth [success=1 default=ignore] pam_succeed_if.so user != {user}\n'
                     f'auth [success=done default=die] {auth(user, mode)}\n')
        elif name in LOGINS:
            rules = (f'account requisite pam_succeed_if.so user != {user}\n'
                     'account requisite pam_succeed_if.so user != root\n')
        else:
            raise ValueError(name)
        changes[PAM / name] = '#%PAM-1.0\n# admin-fido\n' + rules + old
    return changes


def write(path, data, mode=0o644):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data.encode())
        os.fchmod(f.fileno(), mode)
        os.fsync(f.fileno())
    os.replace(f.name, path)
    run('restorecon', str(path))


def recover():
    for backup in sorted(STATE.glob('pam-*')):
        target = PAM / backup.name[4:]
        if target.read_bytes() != backup.read_bytes():
            if not target.read_bytes().startswith(b'#%PAM-1.0\n# admin-fido\n'):
                raise RuntimeError(f'Review local edits to {target}')
            run('cp', '-a', str(backup), str(target))
    for path in (CHECK, KEYS, RULE, USER):
        path.unlink(missing_ok=True)
    print('Original policy restored. Retain backup for review:', STATE)


def enroll(user, mode):
    records = []
    for label in ('primary', 'spare'):
        input(f'Connect ONLY the {label} key. Press Enter to register and test it. ')
        options = {'pin': ['-N'], 'uv': ['-V'], 'touch': []}[mode]
        line = run('pamu2fcfg', '-u', user, '-o', 'pam://admin-' + user,
                   *options, stdout=subprocess.PIPE).stdout.strip()
        owner, sep, record = line.partition(':')
        if owner != user or not sep or not record or ':' in record or '\n' in line:
            raise ValueError('Unexpected mapping')
        write(KEYS, line + '\n', 0o600)
        write(CHECK, 'auth requisite ' + auth(user, mode) + '\n')
        run('pamtester', CHECK.name, user, 'authenticate')
        records.append(record)
    CHECK.unlink()
    write(KEYS, user + ':' + ':'.join(records) + '\n', 0o600)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['plan', 'apply', 'restore'])
    parser.add_argument('--user')
    parser.add_argument('--mode', choices=MODES, default='pin')
    args = parser.parse_args()
    os.environ['PATH'] = '/usr/sbin:/usr/bin'
    os.umask(0o077)
    if args.action != 'plan' and (os.getuid() or not Path('/etc/fedora-release').exists()):
        parser.error('Requires Fedora and root')
    if args.action == 'restore':
        if not (STATE / 'ready').exists():
            parser.error('No complete snapshot')
        return recover()
    user = args.user
    if not user or pwd.getpwnam(user).pw_uid < 1000:
        parser.error('Select an existing non-system administrator')
    files = {}
    for name in ('su', 'sudo', *LOGINS):
        path = PAM / name
        if name in LOGINS and not path.exists():
            continue
        if path.is_symlink() or not path.is_file():
            parser.error(f'Unsupported PAM layout at {path}')
        files[name] = path.read_text()
    try:
        changes = policy(user, args.mode, files)
    except ValueError as exc:
        parser.error(str(exc))
    for path in (USER, RULE, KEYS, CHECK, STATE):
        if os.path.lexists(path):
            parser.error(f'Refusing to overwrite {path}')
    print('Mode:', args.mode, 'Account:', user, 'Targets:', *changes, KEYS, CHECK)
    if args.action == 'plan':
        return
    for command in ('pamtester', 'pamu2fcfg', 'visudo', 'restorecon', 'cp'):
        if not shutil.which(command):
            parser.error('Missing ' + command)
    run('visudo', '-c')
    if input('Disposable VM with recovery console? Type APPLY: ') != 'APPLY':
        return
    STATE.mkdir(mode=0o700)
    for name in files:
        run('cp', '-a', str(PAM / name), str(STATE / ('pam-' + name)))
    (STATE / 'ready').touch()
    try:
        enroll(user, args.mode)
        for path, data in changes.items():
            write(path, data, 0o440 if path == RULE else 0o644)
        run('visudo', '-c')
        import select
        print('Test both keys from a second terminal. Type KEEP within 180 seconds.', flush=True)
        if not select.select([0], [], [], 180)[0] or input() != 'KEEP':
            raise RuntimeError('Unconfirmed policy')
    except BaseException:
        recover()
        raise


if __name__ == '__main__':
    main()
