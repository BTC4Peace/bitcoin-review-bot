"""Stdlib-only Windows Credential Manager (Generic Credentials) lookup."""

from __future__ import annotations

import ctypes
import functools
import os
from typing import Any

CRED_TYPE_GENERIC = 1
_ERROR_ACCESS_DENIED = 5
_ERROR_NO_SUCH_LOGON_SESSION = 1312
_UNAVAILABLE_WIN_ERRORS = frozenset({_ERROR_ACCESS_DENIED, _ERROR_NO_SUCH_LOGON_SESSION})
CREDENTIAL_TARGET_PREFIX = "bitcoin-review-bot/"
DISABLE_CREDENTIAL_MANAGER_ENV = "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER"

_cred_mgr_unavailable = False


class _FILETIME(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", ctypes.c_uint32),
        ("dwHighDateTime", ctypes.c_uint32),
    ]


class _CREDENTIALW(ctypes.Structure):
    _fields_ = [
        ("Flags", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
        ("TargetName", ctypes.c_wchar_p),
        ("Comment", ctypes.c_wchar_p),
        ("LastWritten", _FILETIME),
        ("CredentialBlobSize", ctypes.c_uint32),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", ctypes.c_uint32),
        ("AttributeCount", ctypes.c_uint32),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", ctypes.c_wchar_p),
        ("UserName", ctypes.c_wchar_p),
    ]


_PCREDENTIALW = ctypes.POINTER(_CREDENTIALW)


def decode_credential_blob(raw: bytes) -> str:
    """Decode a Windows Credential Manager blob (UTF-16-LE from cmdkey/GUI, or UTF-8)."""
    if not raw:
        return ""
    if len(raw) % 2 == 0 and b"\x00" in raw:
        try:
            return raw.decode("utf-16-le").rstrip("\x00").strip()
        except UnicodeDecodeError:
            pass
    try:
        return raw.decode("utf-8").rstrip("\x00").strip()
    except UnicodeDecodeError:
        if len(raw) % 2 == 0:
            try:
                return raw.decode("utf-16-le").rstrip("\x00").strip()
            except UnicodeDecodeError:
                pass
        return raw.decode("utf-8", errors="replace").rstrip("\x00").strip()


@functools.lru_cache(maxsize=1)
def _get_advapi32() -> Any:
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)  # type: ignore[attr-defined]
    advapi32.CredReadW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.POINTER(_PCREDENTIALW),
    ]
    advapi32.CredReadW.restype = ctypes.c_int
    advapi32.CredFree.argtypes = [ctypes.c_void_p]
    advapi32.CredFree.restype = None
    return advapi32


def read_windows_credential(target_name: str, *, _advapi32: Any | None = None) -> str:
    """Read a Generic Credential secret from Windows Credential Manager via CredReadW.

    Returns an empty string on non-Windows platforms or when the credential does not exist.
    """
    global _cred_mgr_unavailable
    if not target_name or "\x00" in target_name:
        return ""
    if _advapi32 is None and (os.name != "nt" or _cred_mgr_unavailable):
        return ""

    advapi32 = _get_advapi32() if _advapi32 is None else _advapi32
    cred_ptr = _PCREDENTIALW()
    if _advapi32 is None:
        ctypes.set_last_error(0)  # type: ignore[attr-defined]
    ok = advapi32.CredReadW(target_name, CRED_TYPE_GENERIC, 0, ctypes.byref(cred_ptr))
    if not ok or not cred_ptr:
        if _advapi32 is None and ctypes.get_last_error() in _UNAVAILABLE_WIN_ERRORS:  # type: ignore[attr-defined]
            _cred_mgr_unavailable = True
        return ""
    try:
        cred = cred_ptr.contents
        size = int(cred.CredentialBlobSize)
        if size <= 0 or not cred.CredentialBlob:
            return ""
        raw = ctypes.string_at(cred.CredentialBlob, size)
        return decode_credential_blob(raw)
    finally:
        advapi32.CredFree(cred_ptr)


def credential_manager_enabled() -> bool:
    """Return True when Windows Credential Manager fallback is active."""
    if os.name != "nt" or _cred_mgr_unavailable:
        return False
    disabled = os.environ.get(DISABLE_CREDENTIAL_MANAGER_ENV, "").strip().lower()
    return disabled not in ("1", "true", "yes")


def credential_target_name(env_name: str) -> str:
    """Map a secret env var name (e.g. 'GH_TOKEN') to its Credential Manager target."""
    return f"{CREDENTIAL_TARGET_PREFIX}{env_name}"


def lookup_credential_manager(env_name: str) -> str:
    """Look up `bitcoin-review-bot/<env_name>` in Windows Credential Manager if enabled."""
    if not credential_manager_enabled():
        return ""
    try:
        return read_windows_credential(credential_target_name(env_name))
    except OSError:
        return ""
