import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import setup


class Launcher(unittest.TestCase):
    def test_shells(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            script = Path('admin').read_text()
            for name, body in {
                'su': 'test "$1" = --pty && test "$7" = demo || exit 88\n'
                      'code=$5; shift 7; exec /bin/sh -c "$code" "$@"',
                'sudo': 'printf "%s\\000" "$@"; exit 37'
            }.items():
                exe = folder / name
                exe.write_text('#!/bin/sh\n' + body + '\n')
                exe.chmod(0o755)
                script = script.replace('/usr/bin/' + name, str(exe))
            launcher = folder / 'admin'
            launcher.write_text(script)
            launcher.chmod(0o755)
            for shell in ('bash', 'zsh', 'fish'):
                with self.subTest(shell=shell):
                    if not shutil.which(shell):
                        self.skipTest(shell)
                    result = subprocess.run([shell, '-c', """./admin echo 'two words' '' '$(false)' '*'
"""], env=dict(os.environ, ADMIN_USER='demo'), cwd=tmp, capture_output=True)
                    self.assertEqual(result.returncode, 37, result.stderr)
                    self.assertEqual(result.stdout, b'-k\0--\0echo\0two words\0\0$(false)\0*\0')

    def test_reject(self):
        for user in ('root', '-bad', 'two words', 'a/b'):
            self.assertEqual(subprocess.call(['./admin', 'true'],
                             env={'ADMIN_USER': user}, stderr=subprocess.PIPE), 64)


class Setup(unittest.TestCase):
    def test_modes(self):
        for mode, bits in [('touch', '00'), ('pin', '10'), ('uv', '01')]:
            files = setup.policy('demo', mode, dict(su='old', sudo='old', login='old'))
            for service in ('su', 'sudo'):
                text = files[setup.PAM / service]
                self.assertIn('default=die', text)
                self.assertIn(f'userpresence=1 pinverification={bits[0]} userverification={bits[1]}', text)
                self.assertTrue(text.endswith('old'))
            self.assertIn('user != root', files[setup.PAM / 'login'])
            self.assertIn('user != demo', files[setup.PAM / 'login'])
            self.assertIn('timestamp_timeout=0', files[setup.RULE])

    def test_existing(self):
        with self.assertRaises(ValueError):
            setup.policy('demo', 'pin', dict(su='pam_u2f.so'))

    def test_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            names = {k: root / k for k in ('STATE', 'PAM', 'KEYS', 'CHECK', 'RULE', 'USER')}
            with patch.multiple(setup, **names):
                setup.STATE.mkdir()
                setup.PAM.mkdir()
                (setup.STATE / 'pam-su').write_text('original')
                target = setup.PAM / 'su'
                target.write_text('#%PAM-1.0\n# admin-fido\nchanged')
                setup.KEYS.touch()
                setup.recover()
                self.assertEqual(target.read_text(), 'original')
                self.assertFalse(setup.KEYS.exists())


if __name__ == '__main__':
    unittest.main()
