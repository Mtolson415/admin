"""admind client: ask for a challenge, approve with a touch, stream the result."""

import argparse
import os
import queue
import select
import shlex
import shutil
import signal
import socket
import sys
import termios
import threading
import time
import tty

from . import __version__, protocol
from .transport import ConnectionClosed, JsonLineConnection, LineError

DEFAULT_SOCKET = "/run/admind/sock"
SAFE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
EX_USAGE = 64
CLIENT_DATA_PREFIX = b"admind-request-v1\n"


class ClientError(Exception):
    def __init__(self, message, exit_code=1):
        super().__init__(message)
        self.exit_code = exit_code


def resolve_command(command, path=SAFE_PATH):
    if not isinstance(command, str) or not command or "\x00" in command:
        raise ClientError("a command is required", EX_USAGE)
    if "/" in command:
        return os.path.abspath(command)
    found = shutil.which(command, path=path)
    if not found:
        raise ClientError(f"command not found in {path}: {command}", 127)
    return found


def collect_env(environ=None):
    environ = os.environ if environ is None else environ
    env = {}
    for key in protocol.ALLOWED_ENV:
        value = environ.get(key)
        if value is None:
            continue
        try:
            env.update(protocol.validate_env({key: value}))
        except protocol.ProtocolError:
            continue
    return env


def build_begin(argv, *, cwd, env=None, tty_mode=False, rows=24, cols=80, path=SAFE_PATH):
    if not argv:
        raise ClientError("a command is required", EX_USAGE)
    executable = resolve_command(argv[0], path)
    full_argv = [executable, *argv[1:]]
    message = {
        "type": "begin",
        "v": protocol.VERSION,
        "action": "exec",
        "argv": full_argv,
        "cwd": os.path.abspath(cwd),
        "env": collect_env() if env is None else env,
        "tty": bool(tty_mode),
    }
    if tty_mode:
        message["rows"] = max(1, min(1000, int(rows)))
        message["cols"] = max(1, min(1000, int(cols)))
    return message


def load_authenticator():
    try:
        from .fido2_backend import Fido2Authenticator
        return Fido2Authenticator()
    except ImportError as exc:
        raise ClientError(
            "the FIDO2 backend needs python3-fido2 on Fedora "
            f"(python3 -c 'import fido2'): {exc}"
        ) from exc
    except Exception as exc:
        raise ClientError(f"cannot use the FIDO2 backend: {exc}") from exc


def verify_challenge(begin, message):
    if not isinstance(message, dict):
        raise ClientError("broker sent an invalid challenge")
    if message.get("type") == "error":
        raise ClientError(f"denied: {message.get('message') or message.get('code')}")
    if message.get("type") != "challenge" or message.get("v") != protocol.VERSION:
        raise ClientError("broker sent an unexpected message instead of a challenge")
    request = message.get("request")
    try:
        protocol.validate_request_shape(request)
    except protocol.ProtocolError as exc:
        raise ClientError(f"broker sent an invalid request: {exc.message}") from exc
    expected = {
        "action": begin["action"],
        "argv": begin["argv"],
        "cwd": begin["cwd"],
        "env": begin["env"],
        "tty": begin["tty"],
        "v": protocol.VERSION,
        "uid": os.getuid(),
    }
    for field, value in expected.items():
        if request.get(field) != value:
            raise ClientError(f"broker request does not match what was asked ({field})")
    challenge = message.get("challenge")
    if message.get("rp_id") != protocol.RP_ID or challenge != protocol.challenge_for(request):
        raise ClientError("broker sent an inconsistent challenge")
    if request["expiry"] <= int(time.time()):
        raise ClientError("broker challenge is already expired")
    return request, challenge


def format_prompt(request):
    lines = [
        "Administrative approval required",
        f"  command: {shlex.join(request['argv'])}",
        f"  cwd: {request['cwd']}",
    ]
    if request["env"]:
        lines.append(
            "  env: " + " ".join(
                f"{key}={shlex.quote(value)}" for key, value in sorted(request["env"].items())
            )
        )
    seconds = max(0, request["expiry"] - int(time.time()))
    lines.append(f"  expires in {seconds}s")
    lines.append("Touch your security key to approve.")
    return "\n".join(lines) + "\n"


def connect(socket_path=None, timeout=15):
    path = socket_path or os.environ.get("ADMIND_SOCKET") or DEFAULT_SOCKET
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(path)
    except OSError as exc:
        sock.close()
        raise ClientError(f"cannot connect to the admind broker at {path}: {exc}") from exc
    return JsonLineConnection(sock)


def authorize(conn, begin, authenticator, prompt_stream=None):
    prompt_stream = prompt_stream or sys.stderr
    try:
        conn.send(begin)
        message = conn.recv_blocking(timeout=15)
    except ConnectionClosed as exc:
        raise ClientError("broker closed the connection before sending a challenge") from exc
    except socket.timeout as exc:
        raise ClientError("timed out waiting for a broker challenge") from exc
    except LineError as exc:
        raise ClientError(f"invalid broker response: {exc.message}") from exc
    request, challenge = verify_challenge(begin, message)
    prompt_stream.write(format_prompt(request))
    prompt_stream.flush()
    try:
        assertion = authenticator.authenticate(request, challenge)
    except Exception as exc:
        raise ClientError(f"security key did not approve the request: {exc}") from exc
    if not isinstance(assertion, dict):
        raise ClientError("security key returned an invalid assertion")
    try:
        conn.send({
            "type": "assertion",
            "credential_id": assertion["credential_id"],
            "authenticator_data": assertion["authenticator_data"],
            "signature": assertion["signature"],
        })
    except (KeyError, ConnectionClosed) as exc:
        raise ClientError(f"could not send the assertion: {exc}") from exc
    while True:
        try:
            answer = conn.recv_blocking(timeout=30)
        except socket.timeout as exc:
            raise ClientError("timed out waiting for the broker") from exc
        except (ConnectionClosed, LineError) as exc:
            raise ClientError("broker closed the connection during authorization") from exc
        kind = answer.get("type")
        if kind == "started":
            return request
        if kind == "error":
            raise ClientError(f"denied: {answer.get('message') or answer.get('code')}")
        raise ClientError("broker sent an unexpected message after the assertion")


class _Sender:
    def __init__(self, conn):
        self.conn = conn
        self.queue = queue.Queue()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def put(self, message):
        self.queue.put(message)

    def _loop(self):
        while True:
            message = self.queue.get()
            if message is None:
                return
            try:
                self.conn.send(message)
            except ConnectionClosed:
                return

    def close(self, timeout=0.2):
        self.queue.put(None)
        self.thread.join(timeout=timeout)


def _decode_output(message, max_bytes=protocol.MAX_OUTPUT_CHUNK):
    try:
        return protocol.b64u_decode(message.get("data"), max_bytes=max_bytes)
    except protocol.ProtocolError as exc:
        raise ClientError(f"invalid output frame: {exc.message}") from exc


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        try:
            written = os.write(fd, view)
        except BlockingIOError:
            continue
        except OSError:
            return
        if written <= 0:
            return
        view = view[written:]


def run_pipe(conn, in_stream=None, out_streams=None):
    in_stream = in_stream or sys.stdin.buffer
    out_streams = out_streams or (sys.stdout.buffer, sys.stderr.buffer)
    stdout, stderr = out_streams
    sender = _Sender(conn)
    stop = threading.Event()

    def pump_stdin():
        try:
            try:
                fd = in_stream.fileno()
            except (AttributeError, OSError, ValueError):
                fd = None
            while not stop.is_set():
                if fd is not None:
                    try:
                        data = os.read(fd, 65536)
                    except InterruptedError:
                        continue
                    except OSError:
                        break
                else:
                    data = in_stream.read(65536)
                if not data:
                    break
                sender.put({"type": "input", "data": protocol.b64u_encode(data)})
        except (OSError, ValueError):
            pass
        finally:
            sender.put({"type": "eof"})

    reader = threading.Thread(target=pump_stdin, daemon=True)
    reader.start()
    code = 1
    try:
        while True:
            try:
                message = conn.recv_blocking()
            except ConnectionClosed as exc:
                raise ClientError("broker closed the connection during execution") from exc
            except LineError as exc:
                raise ClientError(f"invalid broker message: {exc.message}") from exc
            kind = message.get("type")
            if kind == "output":
                stream = message.get("stream")
                target = stderr if stream == "stderr" else stdout
                try:
                    target.write(_decode_output(message))
                    target.flush()
                except (BrokenPipeError, OSError, ValueError):
                    pass
            elif kind == "exit":
                code = int(message.get("code", 1))
                break
            elif kind == "error":
                sys.stderr.write(f"admind: {message.get('message') or message.get('code')}\n")
                code = 1
                break
            else:
                raise ClientError("broker sent an unexpected message during execution")
    finally:
        stop.set()
        sender.close()
        conn.close()
    return code


def _terminal_size(out_fd):
    try:
        columns, lines = os.get_terminal_size(out_fd)
    except OSError:
        columns, lines = 80, 24
    return max(1, min(1000, lines)), max(1, min(1000, columns))


def run_tty(conn, in_fd=0, out_fd=1, err_fd=2):
    previous = termios.tcgetattr(in_fd)
    tty.setraw(in_fd)
    sender = _Sender(conn)
    resize = [True]
    stdin_open = [True]
    install_signals = threading.current_thread() is threading.main_thread()
    old_winch = old_term = old_hup = None

    def on_winch(_signum, _frame):
        resize[0] = True

    def on_terminate(signum, _frame):
        raise ClientError("terminated by signal", 128 + signum)

    def send_winsize():
        rows, cols = _terminal_size(out_fd)
        sender.put({"type": "winsize", "rows": rows, "cols": cols})

    if install_signals:
        old_winch = signal.getsignal(signal.SIGWINCH)
        old_term = signal.getsignal(signal.SIGTERM)
        old_hup = signal.getsignal(signal.SIGHUP)
        signal.signal(signal.SIGWINCH, on_winch)
        signal.signal(signal.SIGTERM, on_terminate)
        signal.signal(signal.SIGHUP, on_terminate)
    code = None
    try:
        while code is None:
            if resize[0]:
                resize[0] = False
                send_winsize()
            try:
                message = conn.pop()
            except LineError as exc:
                raise ClientError(f"invalid broker message: {exc.message}") from exc
            if message is not None:
                kind = message.get("type")
                if kind == "output":
                    _write_all(out_fd, _decode_output(message))
                elif kind == "exit":
                    code = int(message.get("code", 1))
                elif kind == "error":
                    text = f"admind: {message.get('message') or message.get('code')}\n"
                    _write_all(err_fd, text.encode("utf-8", "replace"))
                    code = 1
                else:
                    raise ClientError("broker sent an unexpected message during execution")
                continue
            watch = [conn.sock]
            if stdin_open[0]:
                watch.append(in_fd)
            try:
                readable, _, _ = select.select(watch, [], [], 0.1)
            except InterruptedError:
                continue
            if conn.sock in readable:
                try:
                    conn.recv_available()
                except ConnectionClosed as exc:
                    raise ClientError("broker closed the connection during execution") from exc
                continue
            if stdin_open[0] and in_fd in readable:
                try:
                    data = os.read(in_fd, 65536)
                except OSError:
                    data = b""
                if data:
                    sender.put({"type": "input", "data": protocol.b64u_encode(data)})
                else:
                    stdin_open[0] = False
                    sender.put({"type": "eof"})
    finally:
        if install_signals:
            signal.signal(signal.SIGWINCH, old_winch)
            signal.signal(signal.SIGTERM, old_term)
            signal.signal(signal.SIGHUP, old_hup)
        try:
            termios.tcsetattr(in_fd, termios.TCSADRAIN, previous)
        except (OSError, termios.error):
            pass
        sender.close()
        conn.close()
    return code


def execute(argv, *, socket_path=None, authenticator=None, cwd=None, env=None,
            stream=None, prompt_stream=None):
    """Run one approved invocation. Returns the remote exit code."""
    in_stream = getattr(stream, "stdin", None) if stream else None
    tty_mode = bool(stream and stream.stdin.isatty() and stream.stdout.isatty())
    cwd = cwd or os.getcwd()
    rows, cols = (24, 80)
    if tty_mode:
        rows, cols = _terminal_size(stream.stdin.fileno())
    begin = build_begin(argv, cwd=cwd, env=env, tty_mode=tty_mode, rows=rows, cols=cols)
    conn = connect(socket_path)
    try:
        request = authorize(conn, begin, authenticator or load_authenticator(), prompt_stream)
        if request["tty"]:
            if stream is None:
                in_fd, out_fd, err_fd = 0, 1, 2
            else:
                in_fd = stream.stdin.fileno()
                out_fd = stream.stdout.fileno()
                err_fd = stream.stderr.fileno()
            return run_tty(conn, in_fd, out_fd, err_fd)
        if stream is None:
            return run_pipe(conn)
        out_streams = (
            getattr(stream.stdout, "buffer", stream.stdout),
            getattr(stream.stderr, "buffer", stream.stderr),
        )
        return run_pipe(conn, getattr(stream.stdin, "buffer", stream.stdin), out_streams)
    finally:
        # run_pipe/run_tty close the connection; this covers early failures.
        try:
            conn.close()
        except Exception:
            pass


def parse_args(argv):
    if not argv:
        return None
    if argv[0] in ("-h", "--help"):
        return None
    return argv


def usage(program="admin"):
    return (
        f"Usage: {program} [--] COMMAND [ARG ...]\n"
        "Ask the admind broker to run one command as root. The exact command is\n"
        "shown and must be approved with a touch of an enrolled security key.\n"
        "\n"
        "  -h, --help      show this help\n"
        "      --version   show version\n"
    )


def main(argv=None, *, stream=None, socket_path=None, authenticator=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in ("-h", "--help"):
        sys.stdout.write(usage())
        return 0
    if args and args[0] == "--version":
        print(f"admind {__version__}")
        return 0
    if args and args[0] == "--":
        args = args[1:]
    if not args or not args[0]:
        sys.stderr.write(usage())
        return EX_USAGE
    if stream is None and sys.stdin.isatty() and sys.stdout.isatty():
        stream = sys
    try:
        return execute(
            args,
            socket_path=socket_path,
            authenticator=authenticator,
            stream=stream,
        )
    except ClientError as exc:
        sys.stderr.write(f"admin: {exc}\n")
        return exc.exit_code
    except KeyboardInterrupt:
        sys.stderr.write("admin: interrupted\n")
        return 130


if __name__ == "__main__":
    sys.exit(main())
