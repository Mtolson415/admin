import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from admind import audit


class AuditTests(unittest.TestCase):
    def test_append_and_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "var" / "audit.jsonl"
            record = audit.append(path, "exec.allowed", argv=["/usr/bin/id"], uid=1000)
            audit.append(path, "exec.exit", pid=1, code=0)
            self.assertEqual(record["event"], "exec.allowed")
            self.assertIn("ts", record)
            events = audit.read(path)
            self.assertEqual([e["event"] for e in events], ["exec.allowed", "exec.exit"])
            self.assertEqual(events[0]["argv"], ["/usr/bin/id"])
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_read_missing(self):
        self.assertEqual(audit.read("/nonexistent/admind/audit.jsonl"), [])

    def test_rejects_bad_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            with self.assertRaises(ValueError):
                audit.append(path, "x", ts="override")
            with self.assertRaises(ValueError):
                audit.append(path, "x", **{"": 1})
            with self.assertRaises(ValueError):
                audit.append(path, "x", blob="y" * (70 * 1024))


if __name__ == "__main__":
    unittest.main()
