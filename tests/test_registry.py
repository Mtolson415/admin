import os
import stat
import tempfile
import unittest
from pathlib import Path

from admind.fake_backend import SoftAuthenticator
from admind.registry import Registry, RegistryError, new_entry


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "credentials.json"
        self.registry = Registry(self.path)
        self.key = SoftAuthenticator.generate()

    def tearDown(self):
        self.tmp.cleanup()

    def test_empty_load(self):
        self.assertEqual(self.registry.load(), {"version": 1, "credentials": []})
        self.assertEqual(self.registry.active(), [])

    def test_add_find_revoke(self):
        entry = self.key.entry("laptop key")
        self.assertEqual(entry["role"], "admin")
        self.assertIsNone(entry["uid_level"])
        self.assertIsNone(entry["revoked_at"])
        self.registry.add(entry)
        self.assertEqual(self.registry.find(self.key.credential_id), entry)
        self.assertEqual(self.registry.active(), [entry])
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.registry.check_permissions(expect_uid=os.getuid())

        revoked = self.registry.revoke(self.key.credential_id, when="2026-12-30T00:00:00Z")
        self.assertEqual(revoked["revoked_at"], "2026-12-30T00:00:00Z")
        self.assertEqual(self.registry.active(), [])
        self.assertEqual(self.registry.find(self.key.credential_id)["revoked_at"], "2026-12-30T00:00:00Z")
        # Revoking twice keeps the first timestamp.
        self.assertEqual(self.registry.revoke(self.key.credential_id)["revoked_at"], "2026-12-30T00:00:00Z")

    def test_duplicate_rejected(self):
        self.registry.add(self.key.entry())
        with self.assertRaises(RegistryError):
            self.registry.add(self.key.entry())

    def test_revoke_unknown(self):
        with self.assertRaises(RegistryError):
            self.registry.revoke("does-not-exist")

    def test_entry_validation(self):
        good = self.key.entry()
        bad_entries = [
            {**good, "role": "superuser"},
            {**good, "uid_level": -1},
            {**good, "uid_level": "0"},
            {**good, "label": ""},
            {**good, "label": "bad\nlabel"},
            {**good, "created_at": "not-a-time"},
            {**good, "revoked_at": "yesterday"},
            {**good, "public_key": {**good["public_key"], "x": "AAAA"}},
            {**good, "id": "not base64!"},
            {**good, "extra": True},
            {k: v for k, v in good.items() if k != "label"},
        ]
        for bad in bad_entries:
            with self.subTest(bad=bad):
                with self.assertRaises(RegistryError):
                    self.registry.save({"version": 1, "credentials": [bad]})

    def test_file_tampering_and_permissions(self):
        self.registry.save({"version": 1, "credentials": []})
        os.chmod(self.path, 0o644)
        with self.assertRaises(RegistryError):
            self.registry.check_permissions()
        self.path.write_text("not json")
        with self.assertRaises(RegistryError):
            self.registry.load()
        self.path.write_text('{"version": 2, "credentials": []}')
        with self.assertRaises(RegistryError):
            self.registry.load()
        self.path.write_text('{"version": 1, "credentials": [{"id": "x"}]}')
        with self.assertRaises(RegistryError):
            self.registry.load()

    def test_locked_update_serializes(self):
        self.registry.add(self.key.entry("one"))
        with self.registry.locked():
            data = self.registry.load()
            data["credentials"][0]["uid_level"] = 1000
            self.registry.save(data)
        self.assertEqual(self.registry.find(self.key.credential_id)["uid_level"], 1000)

    def test_no_temp_files_left(self):
        self.registry.add(self.key.entry())
        self.assertEqual(
            sorted(p.name for p in self.path.parent.iterdir()),
            ["credentials.json", "credentials.json.lock"],
        )


if __name__ == "__main__":
    unittest.main()
