"""Internal helper: acquire a controlling PTY and exec a target command.

The broker starts this helper as a normal subprocess instead of using
preexec_fn in its threaded process, so no Python code runs between fork and
exec in the broker itself.
"""

import fcntl
import json
import os
import sys
import termios


def main():
    if len(sys.argv) != 2:
        return 2
    fd = int(sys.argv[1])
    chunks = []
    while True:
        data = os.read(fd, 65536)
        if not data:
            break
        chunks.append(data)
    os.close(fd)
    try:
        config = json.loads(b"".join(chunks).decode("utf-8"))
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)
        os.chdir(config["cwd"])
        argv = list(config["argv"])
        os.execve(argv[0], argv, dict(config["env"]))
    except BaseException as exc:
        try:
            os.write(2, f"admind-spawn: {exc}\n".encode("utf-8", "replace"))
        except OSError:
            pass
        return 127


if __name__ == "__main__":
    sys.exit(main())
