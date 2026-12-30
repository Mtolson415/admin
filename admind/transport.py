"""Newline-delimited JSON framing over a stream socket."""

import json
import socket

from . import protocol


class ConnectionClosed(Exception):
    pass


class LineError(protocol.ProtocolError):
    pass


class JsonLineConnection:
    def __init__(self, sock, max_line=protocol.MAX_LINE_BYTES):
        self.sock = sock
        self.buffer = bytearray()
        self.max_line = max_line

    def send(self, message):
        data = json.dumps(message, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"
        try:
            self.sock.sendall(data)
        except (BrokenPipeError, ConnectionResetError, OSError) as exc:
            raise ConnectionClosed() from exc

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def _extract_line(self):
        index = self.buffer.find(b"\n")
        if index == -1:
            return None
        line = bytes(self.buffer[:index])
        del self.buffer[:index + 1]
        if not line:
            return None
        try:
            value = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise LineError("bad_request", "invalid JSON") from exc
        if not isinstance(value, dict):
            raise LineError("bad_request", "message must be an object")
        return value

    def _append(self, chunk):
        self.buffer.extend(chunk)
        if len(self.buffer) > self.max_line and b"\n" not in self.buffer:
            raise LineError("too_large", "message exceeds line limit")

    def recv_blocking(self, timeout=None):
        """Read one JSON object, waiting at most timeout seconds (None = forever)."""
        previous = self.sock.gettimeout()
        self.sock.settimeout(timeout)
        try:
            while True:
                line = self._extract_line()
                if line is not None:
                    return line
                chunk = self.sock.recv(65536)
                if not chunk:
                    raise ConnectionClosed()
                self._append(chunk)
        finally:
            self.sock.settimeout(previous)

    def recv_available(self):
        """Read whatever is currently available without blocking."""
        try:
            chunk = self.sock.recv(65536)
        except (BlockingIOError, InterruptedError):
            return False
        except (ConnectionResetError, OSError) as exc:
            raise ConnectionClosed() from exc
        if not chunk:
            raise ConnectionClosed()
        self._append(chunk)
        return True

    def pop(self):
        """Return the next complete JSON object from buffered data, or None."""
        return self._extract_line()
