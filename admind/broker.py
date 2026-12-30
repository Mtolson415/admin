"""admind broker: verify signed requests and execute one command as root."""

import argparse
import errno
import json
import os
import selectors
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

from . import __version__, audit, protocol
from .registry import Registry, RegistryError
from .transport import ConnectionClosed, JsonLineConnection, LineError

DEFAULT_SOCKET = "/run/admind/sock"
DEFAULT_REGISTRY = "/etc/admind/credentials.json"
DEFAULT_AUDIT = "/var/log/admind/audit.jsonl"
DEFAULT_CONFIG = "/etc/admind/config.json"
DEFAULT_TTL = 60
MAX_TTL = 600
SO_PEERCRED = getattr(socket, "SO_PEERCRED", 17)
PEERCRED_STRUCT = "3i"

BASE_ENV = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME": "/root",
    "USER": "root",
    "LOGNAME": "root",
    "SHELL": "/bin/sh",
}


class ConfigError(ValueError):
    pass


def machine_id():
    try:
        value = Path("/etc/machine-id").read_text(encoding="ascii").strip()
    except OSError:
        return "unknown-host"
    if not value or len(value) > 128:
        return "unknown-host"
    return value


class BrokerConfig:
    def __init__(
        self,
        *,
        request_uid,
        socket_path=DEFAULT_SOCKET,
        registry_path=DEFAULT_REGISTRY,
        audit_path=DEFAULT_AUDIT,
        host_id=None,
        nonce_ttl=DEFAULT_TTL,
        cleanup_grace=0.2,
        max_connections=16,
        challenges_per_minute=60,
        audit_max_bytes=audit.DEFAULT_MAX_BYTES,
        audit_backups=audit.DEFAULT_BACKUP_COUNT,
    ):
        if not isinstance(request_uid, int) or isinstance(request_uid, bool) or request_uid < 0:
            raise ConfigError("request_uid must be a non-negative integer")
        for name, value in (
            ("socket_path", socket_path),
            ("registry_path", registry_path),
            ("audit_path", audit_path),
        ):
            if not isinstance(value, str) or not os.path.isabs(value) or "\x00" in value:
                raise ConfigError(f"{name} must be an absolute path")
        if host_id is None:
            host_id = machine_id()
        if not isinstance(host_id, str) or not host_id or len(host_id) > 128:
            raise ConfigError("host_id must be a non-empty string")
        if not isinstance(nonce_ttl, int) or isinstance(nonce_ttl, bool) or not 1 <= nonce_ttl <= MAX_TTL:
            raise ConfigError("nonce_ttl out of range")
        if not isinstance(cleanup_grace, (int, float)) or not 0 <= cleanup_grace <= 30:
            raise ConfigError("cleanup_grace out of range")
        if not isinstance(max_connections, int) or isinstance(max_connections, bool) or not 1 <= max_connections <= 1024:
            raise ConfigError("max_connections out of range")
        if (not isinstance(challenges_per_minute, int) or isinstance(challenges_per_minute, bool)
                or not 0 <= challenges_per_minute <= 100000):
            raise ConfigError("challenges_per_minute out of range")
        if (not isinstance(audit_max_bytes, int) or isinstance(audit_max_bytes, bool)
                or not 0 <= audit_max_bytes <= 2**31):
            raise ConfigError("audit_max_bytes out of range")
        if (not isinstance(audit_backups, int) or isinstance(audit_backups, bool)
                or not 0 <= audit_backups <= 100):
            raise ConfigError("audit_backups out of range")
        self.request_uid = request_uid
        self.socket_path = socket_path
        self.registry_path = registry_path
        self.audit_path = audit_path
        self.host_id = host_id
        self.nonce_ttl = nonce_ttl
        self.cleanup_grace = float(cleanup_grace)
        self.max_connections = max_connections
        self.challenges_per_minute = challenges_per_minute
        self.audit_max_bytes = audit_max_bytes
        self.audit_backups = audit_backups

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            raise ConfigError("config must be a JSON object")
        if data.get("version", 1) != 1:
            raise ConfigError("unsupported config version")
        if "request_uid" not in data:
            raise ConfigError("request_uid is required")
        allowed = {
            "version", "request_uid", "socket_path", "registry_path", "audit_path",
            "host_id", "nonce_ttl", "cleanup_grace", "max_connections",
            "challenges_per_minute", "audit_max_bytes", "audit_backups",
        }
        if set(data) - allowed:
            raise ConfigError("config has unexpected fields")
        return cls(**{k: v for k, v in data.items() if k != "version"})

    @classmethod
    def from_file(cls, path):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            raise ConfigError(f"cannot read config: {exc}") from exc
        return cls.from_dict(data)


def session_members(session_id):
    """PIDs whose kernel session id equals session_id (Linux /proc)."""
    members = []
    if not isinstance(session_id, int) or session_id <= 1:
        return members
    try:
        entries = os.listdir("/proc")
    except OSError:
        return members
    for name in entries:
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as handle:
                data = handle.read()
            rest = data[data.rfind(b")") + 2:].split()
            if len(rest) > 3 and int(rest[3]) == session_id:
                members.append(int(name))
        except (OSError, ValueError, IndexError):
            continue
    return members


def _pid_exists(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class Broker:
    def __init__(self, config, *, time_fn=time.time, listen_socket=None):
        if not isinstance(config, BrokerConfig):
            raise TypeError("config must be a BrokerConfig")
        self.config = config
        self.registry = Registry(config.registry_path)
        self._time = time_fn
        self._consumed = {}
        self._lock = threading.Lock()
        self._active = 0
        self._challenges = []
        self._stop = threading.Event()
        self._listener = listen_socket
        self._owns_listener = listen_socket is None
        self._threads = set()

    # -- lifecycle ---------------------------------------------------------

    def bind(self):
        if self._listener is not None:
            return self._listener
        path = self.config.socket_path
        parent = os.path.dirname(path)
        os.makedirs(parent, mode=0o755, exist_ok=True)
        if os.path.lexists(path):
            st = os.lstat(path)
            if not stat.S_ISSOCK(st.st_mode):
                raise RuntimeError(f"refusing to replace non-socket {path}")
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                probe.connect(path)
            except OSError:
                os.unlink(path)
            else:
                raise RuntimeError(f"another broker is already listening on {path}")
            finally:
                probe.close()
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(path)
        os.chmod(path, 0o600)
        if os.geteuid() == 0 and self.config.request_uid != 0:
            os.chown(path, self.config.request_uid, -1)
        sock.listen(16)
        sock.settimeout(0.2)
        self._listener = sock
        self._owns_listener = True
        return sock

    def close(self):
        self._stop.set()
        listener = self._listener
        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass
        if self._owns_listener:
            try:
                if os.path.lexists(self.config.socket_path):
                    os.unlink(self.config.socket_path)
            except OSError:
                pass

    def serve_forever(self):
        if os.geteuid() == 0 and os.path.exists(self.config.registry_path):
            self.registry.check_permissions(expect_uid=0)
        listener = self.bind()
        while not self._stop.is_set():
            try:
                client, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    break
                raise
            thread = threading.Thread(target=self._handle_wrapper, args=(client,), daemon=True)
            self._threads.add(thread)
            thread.start()

    def _handle_wrapper(self, client):
        with self._lock:
            if self._active >= self.config.max_connections:
                busy = True
            else:
                self._active += 1
                busy = False
        if busy:
            conn = JsonLineConnection(client)
            self._audit("request.denied", code="busy")
            try:
                conn.send({"type": "error", "code": "busy", "message": "too many concurrent requests"})
            except ConnectionClosed:
                pass
            conn.close()
            return
        try:
            peer = client.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, struct.calcsize(PEERCRED_STRUCT))
            peer_pid, peer_uid, peer_gid = struct.unpack(PEERCRED_STRUCT, peer)
            self._handle(client, (peer_pid, peer_uid, peer_gid))
        except Exception:
            traceback.print_exc()
            try:
                JsonLineConnection(client).send({
                    "type": "error", "code": "internal_error", "message": "internal broker error",
                })
            except Exception:
                pass
            try:
                client.close()
            except OSError:
                pass
        finally:
            with self._lock:
                self._active = max(0, self._active - 1)
            self._threads.discard(threading.current_thread())

    # -- helpers -----------------------------------------------------------

    def _now(self):
        return int(self._time())

    def _audit(self, event, **fields):
        try:
            audit.append(
                self.config.audit_path, event,
                max_bytes=self.config.audit_max_bytes,
                backup_count=self.config.audit_backups,
                **fields,
            )
        except Exception:
            traceback.print_exc()

    def _allow_challenge(self):
        limit = self.config.challenges_per_minute
        if not limit:
            return True
        now = self._time()
        with self._lock:
            cutoff = now - 60
            self._challenges = [stamp for stamp in self._challenges if stamp > cutoff]
            if len(self._challenges) >= limit:
                return False
            self._challenges.append(now)
            return True

    def _prune_consumed(self, now):
        for nonce in [n for n, expiry in self._consumed.items() if expiry < now]:
            del self._consumed[nonce]

    def _reject(self, conn, code, message, *, uid=None, **fields):
        if uid is not None:
            fields.setdefault("uid", uid)
        fields.setdefault("code", code)
        self._audit("request.denied", **fields)
        try:
            conn.send({"type": "error", "code": code, "message": message})
        except ConnectionClosed:
            pass
        conn.close()

    # -- connection flow ---------------------------------------------------

    def _handle(self, client, peer):
        conn = JsonLineConnection(client)
        peer_uid = peer[1]
        if peer_uid != self.config.request_uid:
            self._reject(conn, "wrong_user", "requester is not the configured user", uid=peer_uid)
            return
        if not self._allow_challenge():
            self._reject(conn, "rate_limited", "too many challenge requests; wait a minute", uid=peer_uid)
            return
        try:
            begin_message = conn.recv_blocking(timeout=15)
            begin, extra = protocol.normalize_begin(begin_message)
            request = protocol.build_request(
                begin=begin,
                uid=peer_uid,
                host_id=self.config.host_id,
                nonce=protocol.make_nonce(),
                now=self._now(),
                ttl=self.config.nonce_ttl,
            )
        except socket.timeout:
            self._reject(conn, "bad_request", "timed out waiting for request", uid=peer_uid)
            return
        except LineError as exc:
            self._reject(conn, exc.code, exc.message, uid=peer_uid)
            return
        except ConnectionClosed:
            conn.close()
            return
        except protocol.ProtocolError as exc:
            self._reject(conn, exc.code, exc.message, uid=peer_uid)
            return

        challenge = protocol.challenge_for(request)
        try:
            conn.send({
                "type": "challenge",
                "v": protocol.VERSION,
                "request": request,
                "challenge": challenge,
                "rp_id": protocol.RP_ID,
            })
        except ConnectionClosed:
            conn.close()
            return

        remaining = max(0.0, request["expiry"] - self._time())
        try:
            answer = conn.recv_blocking(timeout=remaining)
        except socket.timeout:
            self._reject(conn, "expired", "challenge expired before an assertion arrived",
                         uid=peer_uid, nonce=request["nonce"])
            return
        except LineError as exc:
            self._reject(conn, exc.code, exc.message, uid=peer_uid, nonce=request["nonce"])
            return
        except ConnectionClosed:
            conn.close()
            return

        if answer.get("type") != "assertion":
            self._reject(conn, "bad_request", "expected an assertion message",
                         uid=peer_uid, nonce=request["nonce"])
            return

        with self._lock:
            self._prune_consumed(self._now())
            if request["nonce"] in self._consumed:
                replayed = True
            else:
                self._consumed[request["nonce"]] = request["expiry"]
                replayed = False
        if replayed:
            self._reject(conn, "replayed", "nonce was already used", uid=peer_uid, nonce=request["nonce"])
            return
        if self._now() > request["expiry"]:
            self._reject(conn, "expired", "challenge expired", uid=peer_uid, nonce=request["nonce"])
            return

        assertion = {
            "credential_id": answer.get("credential_id"),
            "authenticator_data": answer.get("authenticator_data"),
            "signature": answer.get("signature"),
        }
        credential_id = assertion["credential_id"]
        entry = None
        if isinstance(credential_id, str) and credential_id:
            try:
                entry = self.registry.find(credential_id)
            except RegistryError as exc:
                self._reject(conn, "internal_error", f"registry error: {exc}",
                             uid=peer_uid, nonce=request["nonce"])
                return
        if entry is None:
            self._reject(conn, "unknown_credential", "credential is not enrolled",
                         uid=peer_uid, nonce=request["nonce"])
            return
        if entry["revoked_at"] is not None:
            self._reject(conn, "revoked", "credential has been revoked",
                         uid=peer_uid, nonce=request["nonce"], credential_id=credential_id)
            return
        try:
            protocol.verify_assertion(request, assertion, entry["public_key"])
        except protocol.ProtocolError as exc:
            self._reject(conn, exc.code, exc.message, uid=peer_uid,
                         nonce=request["nonce"], credential_id=credential_id)
            return
        if entry["role"] != "admin":
            self._reject(conn, "not_authorized", "credential role is not permitted",
                         uid=peer_uid, nonce=request["nonce"], credential_id=credential_id)
            return

        self._execute(conn, request, extra, entry)

    # -- execution ---------------------------------------------------------

    def _check_command(self, request):
        exe = request["argv"][0]
        if not os.path.exists(exe):
            raise protocol.ProtocolError("exec_failed", "executable does not exist")
        if not os.path.isfile(exe):
            raise protocol.ProtocolError("exec_failed", "executable is not a regular file")
        if not os.access(exe, os.X_OK):
            raise protocol.ProtocolError("exec_failed", "executable is not executable")
        if not os.path.isdir(request["cwd"]):
            raise protocol.ProtocolError("exec_failed", "working directory does not exist")

    def _execute(self, conn, request, extra, entry):
        try:
            self._check_command(request)
        except protocol.ProtocolError as exc:
            self._reject(conn, "exec_failed", exc.message, uid=request["uid"],
                         nonce=request["nonce"], argv=request["argv"],
                         credential_id=entry["id"])
            return
        if request["tty"]:
            self._run_tty(conn, request, extra, entry)
        else:
            self._run_pipe(conn, request, entry)

    def _make_env(self, request_env):
        env = dict(BASE_ENV)
        env.update(request_env)
        return env

    def _run_pipe(self, conn, request, entry):
        env = self._make_env(request["env"])
        try:
            child = subprocess.Popen(
                request["argv"],
                cwd=request["cwd"],
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
                close_fds=True,
            )
        except OSError as exc:
            self._audit("request.denied", code="exec_failed", uid=request["uid"],
                        nonce=request["nonce"], argv=request["argv"],
                        credential_id=entry["id"], message=str(exc))
            try:
                conn.send({"type": "error", "code": "exec_failed", "message": str(exc)})
            except ConnectionClosed:
                pass
            conn.close()
            return

        session_id = child.pid
        self._audit("exec.allowed", credential_id=entry["id"], label=entry["label"],
                    role=entry["role"], uid=request["uid"], argv=request["argv"],
                    cwd=request["cwd"], env=request["env"], tty=False,
                    nonce=request["nonce"], pid=child.pid)
        try:
            conn.send({"type": "started", "pid": child.pid, "tty": False})
        except ConnectionClosed:
            self._abort_child(child, session_id)
            self._audit("exec.aborted", pid=child.pid, argv=request["argv"],
                        reason="client_disconnected")
            conn.close()
            return

        stdin_fd = child.stdin.fileno()
        outputs = {
            child.stdout.fileno(): ("stdout", child.stdout),
            child.stderr.fileno(): ("stderr", child.stderr),
        }
        for fd in (stdin_fd, *outputs):
            os.set_blocking(fd, False)

        selector = selectors.DefaultSelector()
        selector.register(conn.sock, selectors.EVENT_READ, "client")
        selector.register(stdin_fd, selectors.EVENT_READ, "stdin")
        for fd, (stream, _fileobj) in outputs.items():
            selector.register(fd, selectors.EVENT_READ, stream)

        stdin_buffer = bytearray()
        stdin_eof = False
        stdin_closed = False
        client_gone = False
        status = None
        post_exit_deadline = None

        def close_stdin():
            nonlocal stdin_closed
            if stdin_closed:
                return
            stdin_closed = True
            try:
                selector.unregister(stdin_fd)
            except (KeyError, ValueError):
                pass
            try:
                child.stdin.close()
            except OSError:
                pass

        def finish_outputs():
            for fd in list(outputs):
                try:
                    selector.unregister(fd)
                except (KeyError, ValueError):
                    pass
                _stream, fileobj = outputs.pop(fd)
                try:
                    fileobj.close()
                except OSError:
                    pass

        try:
            while outputs or status is None:
                if status is None:
                    polled = child.poll()
                    if polled is not None:
                        status = polled
                        self._terminate_session(session_id, self.config.cleanup_grace)
                        post_exit_deadline = time.monotonic() + 0.5
                if post_exit_deadline is not None and time.monotonic() >= post_exit_deadline:
                    break
                timeout = 0.1
                if post_exit_deadline is not None:
                    timeout = max(0.0, min(timeout, post_exit_deadline - time.monotonic()))
                events = selector.select(timeout)
                for key, _mask in events:
                    if key.data == "client":
                        try:
                            conn.recv_available()
                        except ConnectionClosed:
                            client_gone = True
                            break
                        except LineError:
                            client_gone = True
                            break
                        while True:
                            try:
                                message = conn.pop()
                            except LineError:
                                client_gone = True
                                break
                            if message is None:
                                break
                            kind = message.get("type")
                            if kind == "input" and not stdin_closed:
                                try:
                                    data = protocol.b64u_decode(
                                        message.get("data"), max_bytes=protocol.MAX_OUTPUT_CHUNK)
                                except protocol.ProtocolError:
                                    client_gone = True
                                    break
                                if data:
                                    stdin_buffer.extend(data)
                                    selector.modify(stdin_fd, selectors.EVENT_READ | selectors.EVENT_WRITE, "stdin")
                            elif kind == "eof":
                                stdin_eof = True
                                if not stdin_buffer:
                                    close_stdin()
                        if client_gone:
                            break
                    elif key.data == "stdin":
                        try:
                            while stdin_buffer:
                                written = os.write(stdin_fd, bytes(stdin_buffer[:65536]))
                                if written <= 0:
                                    break
                                del stdin_buffer[:written]
                        except BlockingIOError:
                            pass
                        except (BrokenPipeError, OSError):
                            stdin_buffer.clear()
                            close_stdin()
                            continue
                        if not stdin_buffer:
                            if stdin_eof:
                                close_stdin()
                            elif not stdin_closed:
                                selector.modify(stdin_fd, selectors.EVENT_READ, "stdin")
                    else:
                        fd = key.fd
                        try:
                            data = os.read(fd, protocol.MAX_OUTPUT_CHUNK)
                        except BlockingIOError:
                            continue
                        except OSError:
                            data = b""
                        if not data:
                            try:
                                selector.unregister(fd)
                            except (KeyError, ValueError):
                                pass
                            _stream, fileobj = outputs.pop(fd, (None, None))
                            if fileobj is not None:
                                try:
                                    fileobj.close()
                                except OSError:
                                    pass
                        else:
                            try:
                                conn.send({
                                    "type": "output",
                                    "stream": key.data,
                                    "data": protocol.b64u_encode(data),
                                })
                            except ConnectionClosed:
                                client_gone = True
                                break
                if client_gone:
                    break
        finally:
            try:
                selector.close()
            except Exception:
                pass

        if client_gone:
            self._abort_child(child, session_id)
            finish_outputs()
            self._audit("exec.aborted", pid=child.pid, argv=request["argv"], reason="client_disconnected")
            conn.close()
            return

        try:
            child.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            self._terminate_session(session_id, self.config.cleanup_grace, force=True)
            child.wait()
        self._terminate_session(session_id, self.config.cleanup_grace)
        finish_outputs()
        if not stdin_closed:
            close_stdin()
        returncode = child.returncode
        if returncode < 0:
            signum = -returncode
            code = 128 + signum
        else:
            signum = None
            code = returncode
        exit_message = {"type": "exit", "code": code}
        if signum is not None:
            exit_message["signal"] = signum
        self._audit("exec.exit", pid=child.pid, argv=request["argv"], code=code,
                    **({"signal": signum} if signum is not None else {}))
        try:
            conn.send(exit_message)
        except ConnectionClosed:
            pass
        conn.close()

    def _run_tty(self, conn, request, extra, entry):
        import fcntl
        import pty
        import termios

        env = self._make_env(request["env"])
        rows = extra.get("rows", 24)
        cols = extra.get("cols", 80)
        master_fd, slave_fd = pty.openpty()
        read_fd = write_fd = None
        try:
            fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
            read_fd, write_fd = os.pipe()
            helper = str(Path(__file__).with_name("spawn.py"))
            try:
                child = subprocess.Popen(
                    [sys.executable, "-I", helper, str(read_fd)],
                    env=env,
                    stdin=slave_fd,
                    stdout=slave_fd,
                    stderr=slave_fd,
                    pass_fds=(read_fd,),
                    close_fds=True,
                )
            except OSError as exc:
                for fd in (master_fd, slave_fd, read_fd, write_fd):
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                self._audit("request.denied", code="exec_failed", uid=request["uid"],
                            nonce=request["nonce"], argv=request["argv"],
                            credential_id=entry["id"], message=str(exc))
                try:
                    conn.send({"type": "error", "code": "exec_failed", "message": str(exc)})
                except ConnectionClosed:
                    pass
                conn.close()
                return
            os.close(read_fd)
            read_fd = None
            payload = json.dumps({
                "argv": request["argv"], "env": env, "cwd": request["cwd"],
            }).encode("utf-8")
            try:
                view = memoryview(payload)
                while view:
                    written = os.write(write_fd, view)
                    view = view[written:]
            except OSError:
                pass
            finally:
                os.close(write_fd)
                write_fd = None
        except BaseException:
            for fd in (master_fd, slave_fd, read_fd, write_fd):
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            raise
        os.close(slave_fd)

        session_id = child.pid
        self._audit("exec.allowed", credential_id=entry["id"], label=entry["label"],
                    role=entry["role"], uid=request["uid"], argv=request["argv"],
                    cwd=request["cwd"], env=request["env"], tty=True,
                    nonce=request["nonce"], pid=child.pid)
        try:
            conn.send({"type": "started", "pid": child.pid, "tty": True})
        except ConnectionClosed:
            self._abort_child(child, session_id)
            self._audit("exec.aborted", pid=child.pid, argv=request["argv"],
                        reason="client_disconnected")
            try:
                os.close(master_fd)
            except OSError:
                pass
            conn.close()
            return

        os.set_blocking(master_fd, False)
        selector = selectors.DefaultSelector()
        selector.register(conn.sock, selectors.EVENT_READ, "client")
        selector.register(master_fd, selectors.EVENT_READ, "master")
        pending = bytearray()
        client_gone = False
        master_eof = False
        status = None
        post_exit_deadline = None

        def master_writable(register):
            if register:
                selector.modify(master_fd, selectors.EVENT_READ | selectors.EVENT_WRITE, "master")
            else:
                selector.modify(master_fd, selectors.EVENT_READ, "master")

        try:
            while True:
                if status is None:
                    polled = child.poll()
                    if polled is not None:
                        status = polled
                        self._terminate_session(session_id, self.config.cleanup_grace)
                        post_exit_deadline = time.monotonic() + 0.5
                if status is not None and master_eof:
                    break
                if post_exit_deadline is not None and time.monotonic() >= post_exit_deadline:
                    break
                timeout = 0.1
                if post_exit_deadline is not None:
                    timeout = max(0.0, min(timeout, post_exit_deadline - time.monotonic()))
                events = selector.select(timeout)
                for key, mask in events:
                    if key.data == "client":
                        try:
                            conn.recv_available()
                        except (ConnectionClosed, LineError):
                            client_gone = True
                            break
                        while True:
                            try:
                                message = conn.pop()
                            except LineError:
                                client_gone = True
                                break
                            if message is None:
                                break
                            kind = message.get("type")
                            if kind == "input":
                                try:
                                    data = protocol.b64u_decode(
                                        message.get("data"), max_bytes=protocol.MAX_OUTPUT_CHUNK)
                                except protocol.ProtocolError:
                                    client_gone = True
                                    break
                                if data:
                                    pending.extend(data)
                                    if not master_eof:
                                        master_writable(True)
                            elif kind == "winsize":
                                size_rows = message.get("rows")
                                size_cols = message.get("cols")
                                if (isinstance(size_rows, int) and isinstance(size_cols, int)
                                        and 1 <= size_rows <= 1000 and 1 <= size_cols <= 1000):
                                    try:
                                        fcntl.ioctl(master_fd, termios.TIOCSWINSZ,
                                                    struct.pack("HHHH", size_rows, size_cols, 0, 0))
                                    except OSError:
                                        pass
                            # eof and unknown messages are ignored in TTY mode
                        if client_gone:
                            break
                    elif key.data == "master":
                        if (mask & selectors.EVENT_WRITE) and pending and not master_eof:
                            try:
                                written = os.write(master_fd, bytes(pending[:65536]))
                                if written > 0:
                                    del pending[:written]
                            except BlockingIOError:
                                pass
                            except OSError:
                                pending.clear()
                            if not pending and not master_eof:
                                master_writable(False)
                        if (mask & selectors.EVENT_READ) and not master_eof:
                            try:
                                data = os.read(master_fd, protocol.MAX_OUTPUT_CHUNK)
                            except BlockingIOError:
                                data = None
                            except OSError:
                                data = b""
                            if data == b"":
                                master_eof = True
                                try:
                                    selector.unregister(master_fd)
                                except (KeyError, ValueError):
                                    pass
                            elif data:
                                try:
                                    conn.send({
                                        "type": "output",
                                        "stream": "tty",
                                        "data": protocol.b64u_encode(data),
                                    })
                                except ConnectionClosed:
                                    client_gone = True
                                    break
                if client_gone:
                    break
        finally:
            try:
                selector.close()
            except Exception:
                pass

        def drain_pty():
            if master_eof:
                return
            while True:
                try:
                    data = os.read(master_fd, protocol.MAX_OUTPUT_CHUNK)
                except (BlockingIOError, OSError):
                    return
                if not data:
                    return
                try:
                    conn.send({"type": "output", "stream": "tty",
                               "data": protocol.b64u_encode(data)})
                except ConnectionClosed:
                    return

        if client_gone:
            self._abort_child(child, session_id)
            self._audit("exec.aborted", pid=child.pid, argv=request["argv"],
                        reason="client_disconnected")
            try:
                os.close(master_fd)
            except OSError:
                pass
            conn.close()
            return

        drain_pty()
        try:
            os.close(master_fd)
        except OSError:
            pass
        try:
            child.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            self._terminate_session(session_id, self.config.cleanup_grace, force=True)
            child.wait()
        self._terminate_session(session_id, self.config.cleanup_grace)
        returncode = child.returncode
        if returncode < 0:
            signum = -returncode
            code = 128 + signum
        else:
            signum = None
            code = returncode
        exit_message = {"type": "exit", "code": code}
        if signum is not None:
            exit_message["signal"] = signum
        self._audit("exec.exit", pid=child.pid, argv=request["argv"], code=code,
                    **({"signal": signum} if signum is not None else {}))
        try:
            conn.send(exit_message)
        except ConnectionClosed:
            pass
        conn.close()

    # -- process/session cleanup ------------------------------------------

    def _terminate_session(self, session_id, grace, *, force=False):
        if not isinstance(session_id, int) or session_id <= 1:
            return
        try:
            if session_id == os.getsid(0):
                return
        except OSError:
            return
        members = [pid for pid in session_members(session_id) if pid not in (os.getpid(),)]
        if not members:
            return
        if not force:
            for pid in members:
                try:
                    os.kill(pid, signal.SIGTERM)
                except (ProcessLookupError, PermissionError):
                    pass
            deadline = time.monotonic() + grace
            while time.monotonic() < deadline:
                if not any(_pid_exists(pid) for pid in session_members(session_id)):
                    return
                time.sleep(0.01)
        for pid in session_members(session_id):
            if pid == os.getpid():
                continue
            try:
                os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass

    def _abort_child(self, child, session_id):
        try:
            os.killpg(child.pid, signal.SIGHUP)
        except (ProcessLookupError, PermissionError, OSError):
            pass
        self._terminate_session(session_id, self.config.cleanup_grace)
        try:
            child.wait(timeout=max(0.5, self.config.cleanup_grace + 0.5))
        except subprocess.TimeoutExpired:
            self._terminate_session(session_id, 0.0, force=True)
            try:
                child.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass


# -- entry point -----------------------------------------------------------


def listener_from_systemd():
    if os.environ.get("LISTEN_PID") != str(os.getpid()):
        return None
    try:
        count = int(os.environ.get("LISTEN_FDS", "0"))
    except ValueError:
        return None
    if count < 1:
        return None
    sock = socket.socket(fileno=3)
    sock.set_inheritable(False)
    sock.setblocking(True)
    return sock


def main(argv=None):
    parser = argparse.ArgumentParser(description="admind broker")
    parser.add_argument("--config", default=DEFAULT_CONFIG)
    parser.add_argument("--version", action="version", version=f"admind {__version__}")
    parser.add_argument("--allow-non-root", action="store_true",
                        help="development only: run without root privileges")
    args = parser.parse_args(argv)
    if os.geteuid() != 0 and not args.allow_non_root:
        parser.error("the broker must run as root (use --allow-non-root for development)")
    try:
        config = BrokerConfig.from_file(args.config)
    except ConfigError as exc:
        parser.error(str(exc))
    broker = Broker(config, listen_socket=listener_from_systemd())
    if broker._listener is not None:
        broker._owns_listener = False
    def stop(_signum, _frame):
        broker.close()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        broker.serve_forever()
    except RegistryError as exc:
        print(f"admind: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        pass
    finally:
        broker.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
