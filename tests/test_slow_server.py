import os
import sys
import threading
import time
import random
import socket

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from pwn import listen, remote  # type: ignore


def _tcp_server_once(port):
    srv = listen("127.0.0.1", port)
    def run():
        t = srv.wait_for_connection()
        try:
            line = t.recvline()
            # random delay before first response
            time.sleep(random.uniform(1.0, 5.0))
            t.sendline(b"ACK:" + line.rstrip(b"\n"))
            # extra interaction: ask for ADD
            t.sendline(b"ADD?")
            query = t.recvline()
            # e.g. b"ADD 2 40\n"
            try:
                parts = query.strip().split()
                if len(parts) == 3 and parts[0] == b"ADD":
                    a = int(parts[1]); b = int(parts[2])
                    # random delay again
                    time.sleep(random.uniform(1.0, 5.0))
                    t.sendline(str(a + b).encode())
                else:
                    t.sendline(b"ERR")
            except Exception:
                t.sendline(b"ERR")
        finally:
            t.close(); srv.close()
    th = threading.Thread(target=run, daemon=True)
    th.start()
    return srv


def _udp_server_once(port):
    # Use our listen UDP which returns a connected tube on first datagram
    srv = listen("127.0.0.1", port, typ="udp")
    def run():
        t = srv.wait_for_connection()
        try:
            line = t.recvline()
            time.sleep(random.uniform(1.0, 5.0))
            t.sendline(b"ACK:" + line.rstrip(b"\n"))
            t.sendline(b"MUL?")
            query = t.recvline()
            try:
                parts = query.strip().split()
                if len(parts) == 3 and parts[0] == b"MUL":
                    a = int(parts[1]); b = int(parts[2])
                    time.sleep(random.uniform(1.0, 5.0))
                    t.sendline(str(a * b).encode())
                else:
                    t.sendline(b"ERR")
            except Exception:
                t.sendline(b"ERR")
        finally:
            t.close(); srv.close()
    th = threading.Thread(target=run, daemon=True)
    th.start()
    return srv


def test_client_handles_random_delay_tcp():
    srv = _tcp_server_once(0)
    # client connects
    r = remote("127.0.0.1", srv.lport, timeout=10.0)
    try:
        r.sendline(b"HELLO")
        # first ack comes after 1-5s, client must wait
        ack = r.recvline(timeout=10.0)
        assert ack == b"ACK:HELLO\n"
        # receive prompt, then reply
        prompt = r.recvline(timeout=10.0)
        assert prompt == b"ADD?\n"
        r.sendline(b"ADD 2 40")
        res = r.recvline(timeout=10.0)
        assert res == b"42\n"
    finally:
        r.close()


def test_client_handles_random_delay_udp():
    srv = _udp_server_once(0)
    r = remote("127.0.0.1", srv.lport, typ="udp", timeout=10.0)
    try:
        r.sendline(b"PING")
        ack = r.recvline(timeout=10.0)
        assert ack == b"ACK:PING\n"
        prompt = r.recvline(timeout=10.0)
        assert prompt == b"MUL?\n"
        r.sendline(b"MUL 6 7")
        res = r.recvline(timeout=10.0)
        assert res == b"42\n"
    finally:
        r.close()

