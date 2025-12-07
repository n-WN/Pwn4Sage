"""Compatibility shim importing the repository's pwn.py implementation.

This allows `from Pwn4Sage.pwn import *` to work when installed as a package
while keeping the single-source implementation in the project root for tests.
"""

# Import the top-level module as our contents.
from importlib import import_module as _import_module

_pwn = _import_module("pwn")

# Re-export everything from top-level pwn.py
globals().update({k: getattr(_pwn, k) for k in getattr(_pwn, "__all__", [])})

# Also expose the module itself as `pwn` to mirror repo tests convenience.
pwn = _pwn

