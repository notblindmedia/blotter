"""Blotter: a malware file checker that looks a file up instead of trusting it."""

__version__ = "0.9.0"

from . import native as _native  # noqa: E402

_native.pure_python()  # before anything imports aiohttp (see native.py)
