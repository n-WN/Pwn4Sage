import os
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from pwn import ssh  # type: ignore


def _ssh_local_ok() -> bool:
    if not shutil.which("ssh"):
        return False
    try:
        # Try a quick localhost probe; BatchMode avoids password prompts
        r = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=1", "localhost", "echo", "ok"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=2,
        )
        return r.returncode == 0 and b"ok" in r.stdout
    except Exception:
        return False


@pytest.mark.skipif(not _ssh_local_ok(), reason="ssh localhost not available")
def test_ssh_wrapper_controlmaster_smoke():
    s = ssh(host="localhost")
    # Run two small commands; ControlMaster should make the second fast, but
    # we only assert correctness to keep the test robust across environments.
    out1 = s["echo"]("hello")
    out2 = s["echo"]("world")
    assert b"hello" in out1
    assert b"world" in out2
