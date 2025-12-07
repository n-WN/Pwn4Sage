import os
import sys
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from pwn import process, remote  # type: ignore


def test_recvregex_basic():
    code = (
        "import sys\n"
        "sys.stdout.write('Hello World!\\n')\n"
        "sys.stdout.write('Wow, such data\\n')\n"
        "sys.stdout.flush()\n"
    )
    io = process([sys.executable, "-u", "-c", code])
    try:
        # skip the first line entirely
        _ = io.recvline()
        # take "Wow," including comma
        got = io.recvuntil(b',')
        assert got.endswith(b',')
        # match a regex for the next phrase until 'data'
        out = io.recvregex(b'.*data')
        assert out == b" such data"
    finally:
        io.close()


def test_udp_recvall_unsupported():
    import socket
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    cli = remote("127.0.0.1", port, typ="udp")
    try:
        with pytest.raises(RuntimeError):
            _ = cli.recvall(timeout=0.1)
    finally:
        cli.close(); srv.close()

