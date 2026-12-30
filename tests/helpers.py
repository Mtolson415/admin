import io
import os
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace

from admind import client, protocol
from admind.broker import Broker, BrokerConfig
from admind.fake_backend import SoftAuthenticator
from admind.transport import ConnectionClosed


class Harness:
    """A broker on a temporary socket with one enrolled software key."""

    def __init__(self, *, ttl=60, request_uid=None, add_key=True, enroll_labels=("test key",), **config_overrides):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.socket_path = str(self.root / "admind.sock")
        self.audit_path = str(self.root / "var" / "audit.jsonl")
        self.registry_path = str(self.root / "etc" / "credentials.json")
        self.clock = [time.time()]
        self.config = BrokerConfig(
            request_uid=os.getuid() if request_uid is None else request_uid,
            socket_path=self.socket_path,
            registry_path=self.registry_path,
            audit_path=self.audit_path,
            host_id="test-host",
            nonce_ttl=ttl,
            cleanup_grace=0.05,
            **config_overrides,
        )
        self.broker = Broker(self.config, time_fn=lambda: self.clock[0])
        self.broker.bind()
        self.thread = None
        self.key = SoftAuthenticator.generate()
        if add_key:
            self.broker.registry.add(self.key.entry("test key"))
        self.keys = [self.key]

    def start(self):
        self.thread = threading.Thread(target=self.broker.serve_forever, daemon=True)
        self.thread.start()
        return self

    def stop(self):
        self.broker.close()
        if self.thread is not None:
            self.thread.join(timeout=2)
        self.tmp.cleanup()

    def connect(self, timeout=10):
        return client.connect(self.socket_path, timeout=timeout)

    def run(self, argv, *, stdin=b"", cwd=None, env=None, key=None):
        stream = SimpleNamespace(
            stdin=io.BytesIO(stdin), stdout=io.BytesIO(), stderr=io.BytesIO()
        )
        prompt = io.StringIO()
        code = client.execute(
            argv,
            socket_path=self.socket_path,
            authenticator=key or self.key,
            cwd=cwd or str(self.root),
            env={} if env is None else env,
            stream=stream,
            prompt_stream=prompt,
        )
        return code, stream.stdout.getvalue(), stream.stderr.getvalue(), prompt.getvalue()


def challenge_roundtrip(conn, begin):
    conn.send(begin)
    message = conn.recv_blocking(timeout=10)
    if message.get("type") != "challenge":
        raise AssertionError(f"expected challenge, got {message}")
    return message


def collect(conn):
    messages = []
    while True:
        try:
            message = conn.recv_blocking(timeout=10)
        except ConnectionClosed:
            return messages
        messages.append(message)
        if message.get("type") in ("exit", "error"):
            return messages


def error_code(messages):
    for message in messages:
        if message.get("type") == "error":
            return message.get("code")
    return None


def begin(argv, cwd="/tmp", env=None, tty=False, **extra):
    message = {
        "type": "begin",
        "v": 1,
        "action": "exec",
        "argv": argv,
        "cwd": cwd,
        "env": {} if env is None else env,
        "tty": tty,
    }
    message.update(extra)
    return message
