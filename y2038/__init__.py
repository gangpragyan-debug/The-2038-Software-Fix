# y2038/__init__.py
"""Year 2038 (Y2038) 64-bit safe timestamp library and codebase hazard scanner."""

from .time64 import (
    INT32_MAX,
    INT32_MIN,
    UINT32_MAX,
    Y2038_OVERFLOW_EPOCH,
    CivilDateTime,
    add_seconds,
    diff_seconds,
    from_unix64,
    is_y2038_safe_int32,
    recover_wrapped_int32,
    to_unix64,
)
from .scanner import Finding, scan_path, scan_text

__all__ = [
    "INT32_MAX",
    "INT32_MIN",
    "UINT32_MAX",
    "Y2038_OVERFLOW_EPOCH",
    "CivilDateTime",
    "Finding",
    "add_seconds",
    "diff_seconds",
    "from_unix64",
    "is_y2038_safe_int32",
    "recover_wrapped_int32",
    "scan_path",
    "scan_text",
    "to_unix64",
]
