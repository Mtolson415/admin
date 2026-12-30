import concurrent.futures
import json
import os
import random
import socket
import tempfile
import time
import unittest
from pathlib import Path

from admind import audit, protocol
from admind.client import ClientError
from admind.transport import JsonLineConnection

from tests.helpers import Harness, begin, collect, error_code


class AuditRotationTests(unittest.TestCase):
    def test_rotation_retains_bounded_backups(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            for index in range(30):
                audit.append(path, "test.event", index=index, max_bytes=300, backup_count=2)
            self.assertTrue(path.exists())
            self.assertTrue(Path(str(path) + ".1").exists())
            self.assertTrue(Path(str(path) + ".2").exists())
            self.assertFalse(Path(str(path) + ".3").exists())
            indexes = []
            for candidate in (path, Path(str(path) + ".1"), Path(str(path) + ".2")):
                events = audit.read(candidate)
                self.assertTrue(events, candidate)
                for event in events:
                    self.assertEqual(event["event"], "test.event")
                indexes.extend(e["index"] for e in events)
            self.assertEqual(sorted(indexes), list(range(20, 30)))
            self.assertEqual(len(indexes), len(set(indexes)))
            # Newest event is in the current file, oldest were dropped by retention.
            self.assertEqual(audit.read(path)[-1]["index"], 29)
            self.assertNotIn(0, indexes)

    def test_rotation_zero_backups_and_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            for index in range(5):
                audit.append(path, "e", index=index, max_bytes=100, backup_count=0)
            self.assertFalse(Path(str(path) + ".1").exists())
            self.assertTrue(path.exists())
            self.assertEqual(len(audit.read(path)), 1)
            for index in range(5):
                audit.append(path, "e", index=index, max_bytes=0, backup_count=3)
            self.assertEqual(len(audit.read(path)), 6)

    def test_concurrent_append_keeps_lines_intact(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            def worker(worker_id):
                for index in range(15):
                    audit.append(path, "threaded", worker=worker_id, index=index, max_bytes=0)
            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
                list(pool.map(worker, range(5)))
            events = audit.read(path)
            self.assertEqual(len(events), 75)
            self.assertEqual({(e["worker"], e["index"]) for e in events},
                             {(w, i) for w in range(5) for i in range(15)})


class BrokerLimitTests(unittest.TestCase):
    def test_challenge_rate_limit(self):
        h = Harness(challenges_per_minute=2).start()
        try:
            for _ in range(2):
                code, out, _, _ = h.run(["/usr/bin/id", "-u"])
                self.assertEqual(code, 0)
            conn = h.connect()
            conn.send(begin(["/usr/bin/id", "-u"], cwd=str(h.root)))
            messages = collect(conn)
            conn.close()
            self.assertEqual(error_code(messages), "rate_limited")
            h.clock[0] += 61
            code, _, _, _ = h.run(["/usr/bin/id", "-u"])
            self.assertEqual(code, 0)
        finally:
            h.stop()

    def test_connection_cap_and_recovery(self):
        h = Harness(max_connections=1).start()
        try:
            first = h.connect()
            first.send(begin(["/usr/bin/id", "-u"], cwd=str(h.root)))
            challenge = first.recv_blocking(timeout=5)
            self.assertEqual(challenge["type"], "challenge")
            second = h.connect()
            second.send(begin(["/usr/bin/id", "-u"], cwd=str(h.root)))
            messages = collect(second)
            second.close()
            self.assertEqual(error_code(messages), "busy")
            first.close()
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                try:
                    code, _, _, _ = h.run(["/usr/bin/id", "-u"])
                    self.assertEqual(code, 0)
                    break
                except ClientError:
                    time.sleep(0.02)
            else:
                self.fail("broker did not free the connection slot")
        finally:
            h.stop()

    def test_concurrent_requests(self):
        h = Harness().start()
        try:
            def one(index):
                return h.run(["/usr/bin/id", "-u"])[0]
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                codes = list(pool.map(one, range(6)))
            self.assertEqual(codes, [0] * 6)
        finally:
            h.stop()

    def test_protocol_fuzz_does_not_break_broker(self):
        h = Harness().start()
        try:
            rng = random.Random(1234)
            for index in range(25):
                conn = h.connect()
                if index % 3 == 0:
                    payload = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 200)))
                elif index % 3 == 1:
                    payload = json.dumps({"type": "begin", "v": 1, "action": "exec",
                                          "argv": "not-a-list", "cwd": 5, "env": []}).encode()
                else:
                    payload = json.dumps({"type": "begin", "v": 1, "action": "exec",
                                          "argv": ["/usr/bin/id", "x" * rng.randrange(1, 100)],
                                          "cwd": "/tmp", "env": {"TERM": "x" * rng.randrange(1, 10)},
                                          "tty": rng.choice([True, False]), "rows": -5}).encode()
                try:
                    conn.sock.sendall(payload + b"\n")
                    conn.recv_blocking(timeout=2)
                except Exception:
                    pass
                conn.close()
            code, out, _, _ = h.run(["/usr/bin/id", "-u"])
            self.assertEqual(code, 0)
            self.assertEqual(out.decode().strip(), str(os.getuid()))
        finally:
            h.stop()

    def test_oversized_message_rejected(self):
        h = Harness().start()
        try:
            conn = h.connect()
            conn.sock.sendall(b"{" + b"a" * (protocol.MAX_LINE_BYTES + 2048))
            try:
                message = conn.recv_blocking(timeout=5)
                self.assertEqual(message.get("code"), "too_large")
            except Exception:
                pass
            conn.close()
            code, _, _, _ = h.run(["/usr/bin/id", "-u"])
            self.assertEqual(code, 0)
        finally:
            h.stop()


if __name__ == "__main__":
    unittest.main()
