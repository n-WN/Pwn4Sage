import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))


def test_import_pwn4sage_star():
    mod = __import__("pwn4sage", fromlist=['*'])
    # Ensure a few public names exist
    assert hasattr(mod, 'remote') and hasattr(mod, 'process')


def test_import_pwn4sage_pwn_star():
    mod = __import__("pwn4sage.pwn", fromlist=['*'])
    assert hasattr(mod, 'remote') and hasattr(mod, 'process')

