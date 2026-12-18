"""Windows DPAPI secret protection helper for NEXUS."""

from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes


CRYPTPROTECT_UI_FORBIDDEN = 0x01


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def dpapi_protect(data: bytes) -> bytes:
    """Encrypt bytes using Windows DPAPI bound to the current logged-in Windows user."""
    if sys.platform != "win32":
        return data
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes.")
    raw = bytes(data)
    buf = ctypes.create_string_buffer(raw, len(raw))
    in_blob = _DATA_BLOB(len(raw), buf)
    out_blob = _DATA_BLOB()
    ok = ctypes.windll.crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "REMOTE296",
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError(f"CryptProtectData failed (error={ctypes.GetLastError()}).")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out_blob.pbData)


def dpapi_unprotect(protected: bytes) -> bytes:
    """Decrypt bytes previously protected with dpapi_protect."""
    if sys.platform != "win32":
        return protected
    if not isinstance(protected, (bytes, bytearray)):
        raise TypeError("protected must be bytes.")
    raw = bytes(protected)
    buf = ctypes.create_string_buffer(raw, len(raw))
    in_blob = _DATA_BLOB(len(raw), buf)
    out_blob = _DATA_BLOB()
    ok = ctypes.windll.crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError(f"CryptUnprotectData failed (error={ctypes.GetLastError()}).")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out_blob.pbData)
