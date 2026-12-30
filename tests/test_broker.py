import json
import os
import socket
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

from admind import audit, protocol
from admind.fake_backend import SoftAuthenticator
from admind.transport import JsonLineConnection

from tests.helpers import Harness, begin, challenge_roundtrip, collect, error_code


class ExecuteTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness().start()

    def tearDown(self):
        self.h.stop()

    def test_execute_id(self):
        code, out, err, prompt = self.h.run(["/usr/bin/id", "-u"])
        self.assertEqual(code, 0)
        self.assertEqual(out, f"{os.getuid()}\n".encode())
        self.assertEqual(err, b"")
        self.assertIn("command: /usr/bin/id -u", prompt)
        self.assertIn("Touch your security key to approve.", prompt)
        self.assertIn("cwd:", prompt)
        events = audit.read(self.h.audit_path)
        allowed = [e for e in events if e["event"] == "exec.allowed"]
        self.assertEqual(len(allowed), 1)
        self.assertEqual(allowed[0]["argv"], ["/usr/bin/id", "-u"])
        self.assertEqual(allowed[0]["credential_id"], self.h.key.credential_id)
        self.assertEqual(allowed[0]["label"], "test key")
        self.assertEqual(allowed[0]["uid"], os.getuid())
        self.assertEqual(allowed[0]["cwd"], str(self.h.root))
        self.assertIsInstance(allowed[0]["pid"], int)
        exits = [e for e in events if e["event"] == "exec.exit"]
        self.assertEqual(exits[-1]["code"], 0)

    def test_exit_code_and_stderr(self):
        code, out, err, _ = self.h.run(["/bin/sh", "-c", "echo oops >&2; exit 7"])
        self.assertEqual(code, 7)
        self.assertEqual(out, b"")
        self.assertEqual(err, b"oops\n")

    def test_stdin_forwarding(self):
        code, out, err, _ = self.h.run(["/usr/bin/cat"], stdin=b"hello\x00world\n")
        self.assertEqual(code, 0)
        self.assertEqual(out, b"hello\x00world\n")

    def test_sanitized_environment(self):
        code, out, err, _ = self.h.run(["/usr/bin/env"], env={"TERM": "xterm-256color"})
        self.assertEqual(code, 0)
        lines = dict(line.split("=", 1) for line in out.decode().splitlines() if "=" in line)
        self.assertEqual(lines["PATH"], "/usr/sbin:/usr/bin:/sbin:/bin")
        self.assertEqual(lines["HOME"], "/root")
        self.assertEqual(lines["USER"], "root")
        self.assertEqual(lines["TERM"], "xterm-256color")

    def test_argument_quoting_shown(self):
        code, out, _, prompt = self.h.run(["/usr/bin/printf", "%s\\n", "two words", "$(false)", "*"])
        self.assertEqual(code, 0)
        self.assertEqual(out, b"two words\n$(false)\n*\n")
        self.assertIn("command: /usr/bin/printf '%s\\n' 'two words' '$(false)' '*'", prompt)

    def test_cleanup_background_session_process(self):
        code, out, _, _ = self.h.run(["/bin/sh", "-c", "sleep 30 & echo $!"])
        self.assertEqual(code, 0)
        pid = int(out.strip())
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.02)
        else:
            self.fail(f"background sleep {pid} survived the invocation")

    def test_exec_failures(self):
        cases = [
            ["/nonexistent/definitely-not-here"],
            ["/tmp"],
            [str(self.h.root / "missing")],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                with self.assertRaises(Exception) as ctx:
                    self.h.run(argv)
                from admind.client import ClientError
                self.assertIsInstance(ctx.exception, ClientError)
        missing_cwd = self.h.root / "no-such-dir"
        from admind.client import ClientError
        with self.assertRaises(ClientError):
            # client build sends cwd; broker rejects it
            import io
            from types import SimpleNamespace
            from admind import client
            stream = SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO(), stderr=io.BytesIO())
            client.execute(["/usr/bin/true"], socket_path=self.h.socket_path,
                           authenticator=self.h.key, cwd=str(missing_cwd), env={}, stream=stream,
                           prompt_stream=io.StringIO())
        denied = [e for e in audit.read(self.h.audit_path) if e["event"] == "request.denied"]
        self.assertTrue(any(e["code"] == "exec_failed" for e in denied))


class DenialTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness().start()

    def tearDown(self):
        self.h.stop()

    def _begin_and_assert(self, assertion_builder, begin_msg=None):
        conn = self.h.connect()
        message = challenge_roundtrip(conn, begin_msg or begin(["/usr/bin/id", "-u"], cwd=str(self.h.root)))
        request = message["request"]
        challenge = message["challenge"]
        assertion = assertion_builder(request, challenge)
        conn.send({"type": "assertion", **assertion})
        messages = collect(conn)
        conn.close()
        return messages

    def test_bad_signature(self):
        def builder(request, challenge):
            assertion = self.h.key.authenticate(request, challenge)
            sig = bytearray(protocol.b64u_decode(assertion["signature"]))
            sig[-1] ^= 0x01
            assertion["signature"] = protocol.b64u_encode(bytes(sig))
            return assertion
        messages = self._begin_and_assert(builder)
        self.assertEqual(error_code(messages), "bad_signature")
        denied = [e for e in audit.read(self.h.audit_path) if e["event"] == "request.denied"]
        self.assertEqual(denied[-1]["code"], "bad_signature")

    def test_tampered_request(self):
        def builder(request, challenge):
            modified = dict(request)
            modified["argv"] = ["/usr/bin/id", "-u", "extra"]
            return self.h.key.authenticate(modified, protocol.challenge_for(modified))
        messages = self._begin_and_assert(builder)
        self.assertEqual(error_code(messages), "bad_signature")

    def test_unknown_credential(self):
        other = SoftAuthenticator.generate()
        def builder(request, challenge):
            return other.authenticate(request, challenge)
        messages = self._begin_and_assert(builder)
        self.assertEqual(error_code(messages), "unknown_credential")

    def test_revoked_credential(self):
        self.h.broker.registry.revoke(self.h.key.credential_id)
        messages = self._begin_and_assert(lambda r, c: self.h.key.authenticate(r, c))
        self.assertEqual(error_code(messages), "revoked")

    def test_expired_challenge(self):
        conn = self.h.connect()
        message = challenge_roundtrip(conn, begin(["/usr/bin/id", "-u"], cwd=str(self.h.root)))
        self.h.clock[0] += self.h.config.nonce_ttl + 5
        request, challenge = message["request"], message["challenge"]
        conn.send({"type": "assertion", **self.h.key.authenticate(request, challenge)})
        messages = collect(conn)
        conn.close()
        self.assertEqual(error_code(messages), "expired")

    def test_nonce_replay(self):
        with mock.patch("admind.broker.protocol.make_nonce", return_value="fixed-nonce"):
            first = self._begin_and_assert(lambda r, c: self.h.key.authenticate(r, c))
        self.assertTrue(any(m.get("type") == "exit" for m in first), first)
        with mock.patch("admind.broker.protocol.make_nonce", return_value="fixed-nonce"):
            second = self._begin_and_assert(lambda r, c: self.h.key.authenticate(r, c))
        self.assertEqual(error_code(second), "replayed")

    def test_wrong_field_type(self):
        conn = self.h.connect()
        conn.send(begin(["/usr/bin/id", "-u"], cwd=str(self.h.root), tty=False))
        message = conn.recv_blocking(timeout=5)
        request = message["request"]
        conn.send({"type": "asssertion"})
        messages = collect(conn)
        conn.close()
        self.assertEqual(error_code(messages), "bad_request")

    def test_relative_executable_rejected(self):
        conn = self.h.connect()
        conn.send(begin(["id", "-u"], cwd=str(self.h.root)))
        messages = collect(conn)
        conn.close()
        self.assertEqual(error_code(messages), "bad_request")

    def test_bad_env_rejected(self):
        conn = self.h.connect()
        conn.send(begin(["/usr/bin/env"], cwd=str(self.h.root), env={"LD_PRELOAD": "/tmp/evil.so"}))
        messages = collect(conn)
        conn.close()
        self.assertEqual(error_code(messages), "bad_request")

    def test_bad_json(self):
        conn = self.h.connect()
        conn.sock.sendall(b"not json\n")
        messages = collect(conn)
        conn.close()
        self.assertEqual(error_code(messages), "bad_request")


class WrongUserTests(unittest.TestCase):
    def test_wrong_uid_rejected(self):
        h = Harness(request_uid=os.getuid() + 1).start()
        try:
            conn = h.connect()
            conn.send(begin(["/usr/bin/id", "-u"], cwd=str(h.root)))
            messages = collect(conn)
            conn.close()
            self.assertEqual(error_code(messages), "wrong_user")
            denied = [e for e in audit.read(h.audit_path) if e["event"] == "request.denied"]
            self.assertEqual(denied[-1]["uid"], os.getuid())
        finally:
            h.stop()


class ClientFlowTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness().start()

    def tearDown(self):
        self.h.stop()

    def test_cli_subprocess_with_fake_key(self):
        key_file = self.h.root / "fake-key.json"
        self.h.key.save(str(key_file))
        result = self._cli(["/usr/bin/id", "-u"], key_file)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.decode(), f"{os.getuid()}\n")
        self.assertIn("command: /usr/bin/id -u", result.stderr.decode())
        self.assertIn("Touch your security key to approve.", result.stderr.decode())

    def test_cli_propagates_exit_code(self):
        key_file = self.h.root / "fake-key.json"
        self.h.key.save(str(key_file))
        result = self._cli(["/bin/sh", "-c", "echo hi; exit 9"], key_file)
        self.assertEqual(result.returncode, 9)
        self.assertEqual(result.stdout, b"hi\n")

    def _cli(self, args, key_file):
        import subprocess
        repo_root = str(Path(__file__).resolve().parent.parent)
        script = (
            "import sys\n"
            "from admind import client\n"
            "from admind.fake_backend import SoftAuthenticator\n"
            "authenticator = SoftAuthenticator.from_file(sys.argv[1])\n"
            "sys.exit(client.main(sys.argv[2:], authenticator=authenticator))\n"
        )
        env = dict(os.environ, ADMIND_SOCKET=self.h.socket_path, PYTHONPATH=repo_root)
        return subprocess.run(
            [sys.executable, "-c", script, str(key_file), *args],
            capture_output=True, env=env, cwd=str(self.h.root), timeout=30,
        )

    def test_fake_key_environment_variable_is_ignored(self):
        key_file = self.h.root / "fake-key.json"
        self.h.key.save(str(key_file))
        from unittest import mock
        from admind import client
        with mock.patch.dict(os.environ, {"ADMIND_FAKE_KEY": str(key_file)}):
            with mock.patch("admind.fido2_backend.Fido2Authenticator",
                            side_effect=RuntimeError("real backend selected")):
                with self.assertRaises(client.ClientError) as ctx:
                    client.load_authenticator()
        self.assertIn("real backend selected", str(ctx.exception))

    def test_cli_usage_and_version(self):
        repo_root = str(Path(__file__).resolve().parent.parent)
        env = dict(os.environ, PYTHONPATH=repo_root)
        import subprocess
        help_result = subprocess.run([sys.executable, "-m", "admind.client", "--help"],
                                     capture_output=True, env=env, timeout=30)
        self.assertEqual(help_result.returncode, 0)
        self.assertIn(b"Usage: admin", help_result.stdout)
        version_result = subprocess.run([sys.executable, "-m", "admind.client", "--version"],
                                        capture_output=True, env=env, timeout=30)
        self.assertEqual(version_result.returncode, 0)
        self.assertIn(b"admind", version_result.stdout)
        usage_result = subprocess.run([sys.executable, "-m", "admind.client"],
                                      capture_output=True, env=env, timeout=30)
        self.assertEqual(usage_result.returncode, 64)

    def test_client_rejects_altered_broker_request(self):
        import io
        from admind import client
        bind = client.build_begin(["/usr/bin/id", "-u"], cwd=str(self.h.root), env={})
        conn = self.h.connect()
        conn.send(bind)
        message = conn.recv_blocking(timeout=5)
        conn.close()
        altered = json.loads(json.dumps(message))
        altered["request"]["argv"] = ["/bin/sh", "-c", "id"]
        altered["challenge"] = protocol.challenge_for(altered["request"])
        with self.assertRaises(client.ClientError):
            client.verify_challenge(bind, altered)
        expired = json.loads(json.dumps(message))
        expired["request"]["expiry"] = int(time.time()) - 10
        expired["request"]["issued"] = expired["request"]["expiry"] - 60
        expired["challenge"] = protocol.challenge_for(expired["request"])
        with self.assertRaises(client.ClientError):
            client.verify_challenge(bind, expired)

    def test_client_with_wrong_key_fails(self):
        other = SoftAuthenticator.generate()
        from admind.client import ClientError
        import io
        from types import SimpleNamespace
        from admind import client
        stream = SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO(), stderr=io.BytesIO())
        with self.assertRaises(ClientError):
            client.execute(["/usr/bin/id", "-u"], socket_path=self.h.socket_path,
                           authenticator=other, cwd=str(self.h.root), env={}, stream=stream,
                           prompt_stream=io.StringIO())

    def test_resolve_command(self):
        from admind import client
        resolved = client.resolve_command("id")
        self.assertTrue(resolved.startswith("/"))
        self.assertTrue(os.access(resolved, os.X_OK))
        self.assertEqual(client.resolve_command("/usr/bin/id"), "/usr/bin/id")
        with self.assertRaises(client.ClientError):
            client.resolve_command("definitely-not-a-real-command-xyz")
        with self.assertRaises(client.ClientError):
            client.resolve_command("")
        self.assertEqual(client.resolve_command("./script", path="/nonexistent"), os.path.abspath("./script"))


if __name__ == "__main__":
    unittest.main()
