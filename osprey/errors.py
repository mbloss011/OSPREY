"""Typed errors: callers get OspreyError, never a raw traceback for bad input."""
from __future__ import annotations
class OspreyError(Exception):
    """Base error for all OSPREY failures."""
class CharterError(OspreyError):
    pass
class ValidationError(OspreyError):
    pass
class LlmError(OspreyError):
    pass
