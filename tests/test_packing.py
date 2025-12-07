import os
import sys

# Ensure local pwn.py is imported
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from pwn import p16, p32, p64, u16, u32, u64  # type: ignore


def test_packing_roundtrip():
    assert p16(0x4142) == b"BA"
    assert u16(b"BA") == 0x4142

    assert p32(0x41424344) == b"DCBA"
    assert u32(b"DCBA") == 0x41424344

    assert p64(0x0102030405060708) == b"\x08\x07\x06\x05\x04\x03\x02\x01"
    assert u64(b"\x08\x07\x06\x05\x04\x03\x02\x01") == 0x0102030405060708

    # u* should pad short inputs with zeroes
    assert u64(b"\xff\xff\xff\xff\xff\xff") == 0x0000ffffffffffff

