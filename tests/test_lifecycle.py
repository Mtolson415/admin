import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from admind import audit, keys, lifecycle
from admind.fake_backend import SoftAuthenticator
from admind.registry import Registry, RegistryError


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.registry_path = str(Path(self.tmp.name) / "etc" / "credentials.json")
        self.audit_path = str(Path(self.tmp.name) / "var" / "audit.jsonl")
        self.registry = Registry(self.registry_path)
        self.key = SoftAuthenticator.generate()

    def tearDown(self):
        self.tmp.cleanup()

    def test_enroll_list_revoke(self):
        entry = lifecycle.enroll_key(
            self.registry,
            credential_id=self.key.credential_id,
            public_key=self.key.public_key,
            label="first key",
            audit_path=self.audit_path,
            when="2026-12-30T00:00:00Z",
        )
        self.assertEqual(entry["label"], "first key")
        self.assertEqual(self.registry.active()[0]["id"], self.key.credential_id)
        listed = lifecycle.list_keys(self.registry)
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["label"], "first key")
        self.assertNotIn("public_key", listed[0])

        revoked = lifecycle.revoke_key(self.registry, self.key.credential_id,
                                       audit_path=self.audit_path, when="2026-12-31T00:00:00Z")
        self.assertEqual(revoked["revoked_at"], "2026-12-31T00:00:00Z")
        self.assertEqual(self.registry.active(), [])
        events = audit.read(self.audit_path)
        self.assertEqual([e["event"] for e in events], ["key.enroll", "key.revoke"])
        self.assertEqual(events[0]["credential_id"], self.key.credential_id)
        self.assertEqual(events[0]["label"], "first key")

    def test_duplicate_and_unknown(self):
        lifecycle.enroll_key(self.registry, credential_id=self.key.credential_id,
                             public_key=self.key.public_key, label="first")
        with self.assertRaises(RegistryError):
            lifecycle.enroll_key(self.registry, credential_id=self.key.credential_id,
                                 public_key=self.key.public_key, label="again")
        with self.assertRaises(RegistryError):
            lifecycle.revoke_key(self.registry, "missing")

    def test_invalid_entry_not_added(self):
        with self.assertRaises(ValueError):
            lifecycle.enroll_key(self.registry, credential_id=self.key.credential_id,
                                 public_key={"bad": "key"}, label="first")
        self.assertEqual(self.registry.load()["credentials"], [])


class KeysCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.registry_path = str(Path(self.tmp.name) / "etc" / "credentials.json")
        self.audit_path = str(Path(self.tmp.name) / "var" / "audit.jsonl")
        self.registry = Registry(self.registry_path)
        self.key = SoftAuthenticator.generate()
        lifecycle.enroll_key(self.registry, credential_id=self.key.credential_id,
                             public_key=self.key.public_key, label="first key",
                             audit_path=self.audit_path)
    def tearDown(self):
        self.tmp.cleanup()

    def _args(self, *extra):
        return ["--registry", self.registry_path, "--audit", self.audit_path, *extra]

    def test_list(self):
        import io
        from contextlib import redirect_stdout
        out = io.StringIO()
        with redirect_stdout(out):
            code = keys.main(self._args("list"), allow_non_root=True)
        self.assertEqual(code, 0)
        rows = json.loads(out.getvalue())
        self.assertEqual(rows[0]["id"], self.key.credential_id)
        self.assertEqual(rows[0]["label"], "first key")

    def test_enroll_with_patched_backend(self):
        new = SoftAuthenticator.generate()
        captured = {}

        def fake_enroll(self, label, exclude_ids=()):
            captured["label"] = label
            captured["exclude"] = list(exclude_ids)
            return {"credential_id": new.credential_id, "public_key": new.public_key}

        import io
        from contextlib import redirect_stdout
        out = io.StringIO()
        with mock.patch("admind.fido2_backend.Fido2Authenticator.enroll", fake_enroll), redirect_stdout(out):
            code = keys.main(self._args("enroll", "--label", "second key", "--no-prompt"), allow_non_root=True)
        self.assertEqual(code, 0)
        self.assertEqual(captured["label"], "second key")
        self.assertEqual(captured["exclude"], [self.key.credential_id])
        self.assertEqual(len(self.registry.active()), 2)
        self.assertIn("Enrolled key 'second key'", out.getvalue())
        events = audit.read(self.audit_path)
        self.assertEqual(events[-1]["event"], "key.enroll")

    def test_revoke_credential_id_with_leading_dash(self):
        from admind import protocol
        dash_key = SoftAuthenticator.generate()
        dash_id = "-" + dash_key.credential_id
        entry = dict(self.registry.find(self.key.credential_id))
        entry["id"] = dash_id
        self.registry.add(entry)
        import io
        from contextlib import redirect_stdout
        out = io.StringIO()
        with redirect_stdout(out):
            code = keys.main(self._args("revoke", dash_id), allow_non_root=True)
        self.assertEqual(code, 0)
        self.assertIsNotNone(self.registry.find(dash_id)["revoked_at"])
        self.assertIn("Revoked key", out.getvalue())

    def test_env_root_bypass_is_ignored(self):
        if os.geteuid() == 0:
            self.skipTest("running as root")
        with mock.patch.dict(os.environ, {"ADMIND_KEYS_ALLOW_NON_ROOT": "1"}):
            with self.assertRaises(SystemExit) as ctx:
                keys.main(self._args("list"))
        self.assertEqual(ctx.exception.code, 2)

    def test_revoke(self):
        import io
        from contextlib import redirect_stdout
        out = io.StringIO()
        with redirect_stdout(out):
            code = keys.main(self._args("revoke", self.key.credential_id), allow_non_root=True)
        self.assertEqual(code, 0)
        self.assertEqual(self.registry.active(), [])
        self.assertIn("Revoked key", out.getvalue())
        self.assertIn("LUKS", out.getvalue())
        with redirect_stdout(io.StringIO()):
            self.assertEqual(keys.main(self._args("revoke", "missing"), allow_non_root=True), 1)


if __name__ == "__main__":
    unittest.main()
