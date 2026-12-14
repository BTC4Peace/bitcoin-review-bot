"""Unit tests for Windows Credential Manager fallback in credentials.py and config.resolve_secret."""

from __future__ import annotations

import ctypes
import os
import unittest
from unittest import mock

from bitcoin_review_bot import config, credentials
from bitcoin_review_bot.config import ConfigError, resolve_secret


class _FakeAdvapi32:
    """Minimal in-memory stand-in for advapi32 CredReadW / CredFree."""

    def __init__(self, store: dict[str, bytes]) -> None:
        self.store = store
        self.read_calls: list[tuple[str, int, int]] = []
        self.freed_count = 0
        self._keepalive: list[object] = []

    def CredReadW(self, target_name: str, cred_type: int, flags: int, out_ptr: object) -> int:
        self.read_calls.append((target_name, cred_type, flags))
        blob = self.store.get(target_name)
        if blob is None:
            return 0
        buf = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob)
        cred = credentials._CREDENTIALW()
        cred.Type = cred_type
        cred.TargetName = target_name
        cred.CredentialBlobSize = len(blob)
        cred.CredentialBlob = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
        self._keepalive.extend([buf, cred])
        ptr_obj = ctypes.pointer(cred)
        self._keepalive.append(ptr_obj)
        # out_ptr is ctypes.byref(_PCREDENTIALW())
        ctypes.cast(out_ptr, ctypes.POINTER(credentials._PCREDENTIALW))[0] = ptr_obj
        return 1

    def CredFree(self, _ptr: object) -> None:
        self.freed_count += 1


class CredentialBlobDecodeTests(unittest.TestCase):
    def test_decode_utf16le_from_cmdkey_and_gui(self) -> None:
        raw = "ghp_secret_token_123".encode("utf-16-le")
        self.assertEqual(credentials.decode_credential_blob(raw), "ghp_secret_token_123")

    def test_decode_utf16le_with_trailing_nul_and_whitespace(self) -> None:
        raw = "  sk-deepseek-456 \x00".encode("utf-16-le")
        self.assertEqual(credentials.decode_credential_blob(raw), "sk-deepseek-456")

    def test_decode_utf8_ascii(self) -> None:
        self.assertEqual(credentials.decode_credential_blob(b"sk-utf8-token\n"), "sk-utf8-token")

    def test_decode_empty(self) -> None:
        self.assertEqual(credentials.decode_credential_blob(b""), "")


class ReadWindowsCredentialTests(unittest.TestCase):
    def test_reads_generic_credential_and_always_frees(self) -> None:
        fake = _FakeAdvapi32(
            {"bitcoin-review-bot/GH_TOKEN": "ghp_from_credman".encode("utf-16-le")}
        )
        val = credentials.read_windows_credential("bitcoin-review-bot/GH_TOKEN", _advapi32=fake)
        self.assertEqual(val, "ghp_from_credman")
        self.assertEqual(
            fake.read_calls,
            [("bitcoin-review-bot/GH_TOKEN", credentials.CRED_TYPE_GENERIC, 0)],
        )
        self.assertEqual(fake.freed_count, 1)

    def test_missing_credential_returns_empty_without_free(self) -> None:
        fake = _FakeAdvapi32({})
        val = credentials.read_windows_credential("bitcoin-review-bot/MISSING", _advapi32=fake)
        self.assertEqual(val, "")
        self.assertEqual(fake.freed_count, 0)

    def test_rejects_empty_or_nul_target_name(self) -> None:
        fake = _FakeAdvapi32({})
        self.assertEqual(credentials.read_windows_credential("", _advapi32=fake), "")
        self.assertEqual(credentials.read_windows_credential("bad\x00name", _advapi32=fake), "")
        self.assertEqual(fake.read_calls, [])

    def test_non_windows_returns_empty(self) -> None:
        with mock.patch.object(credentials.os, "name", "posix"):
            self.assertFalse(credentials.credential_manager_enabled())
            self.assertEqual(credentials.read_windows_credential("bitcoin-review-bot/GH_TOKEN"), "")
            self.assertEqual(credentials.lookup_credential_manager("GH_TOKEN"), "")


class ResolveSecretCredentialManagerTests(unittest.TestCase):
    def test_env_var_takes_precedence_over_credential_manager(self) -> None:
        with (
            mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_from_env"}, clear=True),
            mock.patch.object(config, "credential_manager_enabled", return_value=True),
            mock.patch.object(config, "lookup_credential_manager", return_value="ghp_from_credman") as lookup,
        ):
            self.assertEqual(resolve_secret("GH_TOKEN", required=True), "ghp_from_env")
            lookup.assert_not_called()

    def test_falls_back_to_credential_manager_when_env_missing(self) -> None:
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(config, "credential_manager_enabled", return_value=True),
            mock.patch.object(config, "lookup_credential_manager", return_value="sk-from-credman") as lookup,
        ):
            self.assertEqual(resolve_secret("DEEPSEEK_API_KEY", required=True), "sk-from-credman")
            lookup.assert_called_once_with("DEEPSEEK_API_KEY")

    def test_explicit_environ_bypasses_credential_manager(self) -> None:
        with (
            mock.patch.object(config, "credential_manager_enabled", return_value=True),
            mock.patch.object(config, "lookup_credential_manager", return_value="sk-from-credman") as lookup,
        ):
            with self.assertRaises(ConfigError):
                resolve_secret("DEEPSEEK_API_KEY", environ={}, required=True)
            lookup.assert_not_called()

    def test_disable_env_flag_disables_credential_manager(self) -> None:
        with mock.patch.dict(
            os.environ,
            {credentials.DISABLE_CREDENTIAL_MANAGER_ENV: "1"},
            clear=True,
        ):
            self.assertFalse(credentials.credential_manager_enabled())

    def test_missing_required_secret_error_mentions_credential_manager_target(self) -> None:
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(config, "credential_manager_enabled", return_value=True),
            mock.patch.object(config, "lookup_credential_manager", return_value=""),
        ):
            with self.assertRaises(ConfigError) as ctx:
                resolve_secret("GH_TOKEN", required=True)
            self.assertIn("bitcoin-review-bot/GH_TOKEN", str(ctx.exception))

    def test_access_denied_short_circuits_subsequent_lookups(self) -> None:
        fake = _FakeAdvapi32({})
        orig_flag = credentials._cred_mgr_unavailable
        try:
            credentials._cred_mgr_unavailable = False
            with (
                mock.patch.object(credentials.os, "name", "nt"),
                mock.patch.object(credentials, "_get_advapi32", return_value=fake),
                mock.patch.object(credentials.ctypes, "set_last_error", create=True),
                mock.patch.object(credentials.ctypes, "get_last_error", return_value=5, create=True),
            ):
                self.assertEqual(credentials.read_windows_credential("bitcoin-review-bot/GH_TOKEN"), "")
                self.assertTrue(credentials._cred_mgr_unavailable)
                self.assertFalse(credentials.credential_manager_enabled())
                # Second call must short-circuit without invoking CredReadW again
                self.assertEqual(credentials.read_windows_credential("bitcoin-review-bot/GH_TOKEN"), "")
                self.assertEqual(len(fake.read_calls), 1)
        finally:
            credentials._cred_mgr_unavailable = orig_flag


if __name__ == "__main__":
    unittest.main()
