import io
import os
import pty
import select
import struct
import termios
import threading
import time
import unittest

from admind import client, protocol

from tests.helpers import Harness, begin, challenge_roundtrip


def read_pty(master, deadline, pattern=None):
    data = b""
    while time.monotonic() < deadline:
        ready, _, _ = select.select([master], [], [], 0.05)
        if not ready:
            if pattern is not None and pattern in data:
                return data
            continue
        try:
            chunk = os.read(master, 65536)
        except OSError:
            break
        if not chunk:
            break
        data += chunk
        if pattern is not None and pattern in data:
            return data
    return data


def read_messages(conn, until_types=("exit", "error")):
    messages = []
    while True:
        message = conn.recv_blocking(timeout=10)
        messages.append(message)
        if message.get("type") in until_types:
            return messages


class BrokerTtyTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness().start()

    def tearDown(self):
        self.h.stop()

    def _start_tty(self, argv, rows=24, cols=80):
        conn = self.h.connect()
        conn.send(begin(argv, cwd=str(self.h.root), tty=True, rows=rows, cols=cols))
        challenge = conn.recv_blocking(timeout=10)
        request = challenge["request"]
        self.assertTrue(request["tty"])
        conn.send({"type": "assertion", **self.h.key.authenticate(request, challenge["challenge"])})
        started = conn.recv_blocking(timeout=10)
        self.assertEqual(started["type"], "started")
        self.assertTrue(started["tty"])
        return conn

    def _tty_output(self, messages):
        return b"".join(
            protocol.b64u_decode(m["data"]) for m in messages
            if m.get("type") == "output" and m.get("stream") == "tty"
        )

    def test_tty_window_size_echo_and_resize(self):
        conn = self._start_tty(
            ["/bin/sh", "-c", "stty size; read line; stty size; printf 'got:%s\\n' \"$line\""],
            rows=31, cols=123,
        )
        messages = []
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            message = conn.recv_blocking(timeout=5)
            messages.append(message)
            if self._tty_output(messages).count(b"31 123") >= 1:
                break
        self.assertIn(b"31 123", self._tty_output(messages))
        # The child is now blocked in read; resize, then send a line.
        conn.send({"type": "winsize", "rows": 40, "cols": 132})
        conn.send({"type": "input", "data": protocol.b64u_encode(b"hello\n")})
        messages.extend(read_messages(conn))
        conn.close()
        output = self._tty_output(messages)
        self.assertIn(b"40 132", output)
        self.assertIn(b"got:hello\r\n", output)
        exit_message = [m for m in messages if m.get("type") == "exit"][0]
        self.assertEqual(exit_message["code"], 0)

    def test_tty_signal_exit(self):
        conn = self._start_tty(["/bin/sh", "-c", "kill -TERM $$"])
        messages = read_messages(conn)
        conn.close()
        exit_message = [m for m in messages if m.get("type") == "exit"][0]
        self.assertEqual(exit_message["code"], 128 + 15)
        self.assertEqual(exit_message["signal"], 15)

    def test_tty_stdin_eof_and_background_cleanup(self):
        conn = self._start_tty(["/bin/sh", "-c", "sleep 30 & echo $!; exit 0"])
        messages = read_messages(conn)
        conn.close()
        output = self._tty_output(messages)
        pid = int(output.strip().splitlines()[0])
        self.assertEqual([m for m in messages if m.get("type") == "exit"][0]["code"], 0)
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.02)
        else:
            self.fail(f"background tty process {pid} survived the invocation")

    def test_tty_audit_marks_tty(self):
        conn = self._start_tty(["/usr/bin/true"])
        read_messages(conn)
        conn.close()
        from admind import audit
        events = audit.read(self.h.audit_path)
        allowed = [e for e in events if e["event"] == "exec.allowed"][-1]
        self.assertTrue(allowed["tty"])


class ClientTtyTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness().start()

    def tearDown(self):
        self.h.stop()

    def test_client_tty_roundtrip(self):
        master, slave = pty.openpty()
        try:
            import fcntl
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 27, 99, 0, 0))
            conn = self.h.connect()
            bind = client.build_begin(
                ["/bin/sh", "-c", "stty size; read line; echo got:$line"],
                cwd=str(self.h.root), env={}, tty_mode=True, rows=27, cols=99,
            )
            prompt = io.StringIO()
            request = client.authorize(conn, bind, self.h.key, prompt_stream=prompt)
            self.assertTrue(request["tty"])
            result = {}

            def run():
                try:
                    result["code"] = client.run_tty(conn, slave, slave, slave)
                except BaseException as exc:  # pragma: no cover - reported by assertion
                    result["error"] = exc

            thread = threading.Thread(target=run, daemon=True)
            thread.start()
            seen = read_pty(master, time.monotonic() + 5, pattern=b"27 99")
            self.assertIn(b"27 99", seen)
            os.write(master, b"hello\n")
            more = read_pty(master, time.monotonic() + 5, pattern=b"got:hello")
            self.assertIn(b"got:hello", seen + more)
            thread.join(timeout=5)
            self.assertFalse(thread.is_alive(), "client tty loop did not finish")
            self.assertNotIn("error", result)
            self.assertEqual(result["code"], 0)
            self.assertIn("command: /bin/sh", prompt.getvalue())
        finally:
            os.close(master)
            os.close(slave)

    def test_client_tty_exit_code_and_signal(self):
        master, slave = pty.openpty()
        try:
            conn = self.h.connect()
            bind = client.build_begin(
                ["/bin/sh", "-c", "printf bye; exit 5"],
                cwd=str(self.h.root), env={}, tty_mode=True, rows=24, cols=80,
            )
            client.authorize(conn, bind, self.h.key, prompt_stream=io.StringIO())
            holder = {}
            thread = threading.Thread(target=lambda: holder.__setitem__("code", client.run_tty(conn, slave, slave, slave)), daemon=True)
            thread.start()
            data = read_pty(master, time.monotonic() + 5)
            thread.join(timeout=5)
            self.assertEqual(holder.get("code"), 5)
            self.assertIn(b"bye", data)
        finally:
            os.close(master)
            os.close(slave)


if __name__ == "__main__":
    unittest.main()
