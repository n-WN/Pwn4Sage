from importlib import import_module as _import_module
_pwn = _import_module('pwn')
__all__ = getattr(_pwn, '__all__', [])
globals().update({k: getattr(_pwn, k) for k in __all__})
pwn = _pwn
