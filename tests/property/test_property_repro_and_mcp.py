"""Hypothesis property-based and differential tests for repro_runner and MCP path jail."""

from __future__ import annotations

import io
import json
import os
import string
import tempfile
import unittest
from pathlib import Path
from typing import Any

from bitcoin_audit_worker.repro_runner import (
    FuzzedDataProviderBuilder,
    _find_boost_suite_injection_point,
    _mask_cpp_comments_and_literals,
    _strip_cpp_comments_and_literals,
    validate_fuzz_input_builder_ast,
    validate_python_test_code,
    validate_repro_spec,
)
from bitcoin_review_bot.repo_mcp_server import handle_rpc_request, serve_stdio
from bitcoin_review_bot.tools import execute_tool, resolve_repo_path, tool_grep_code, tool_list_dir

try:
    from tests.property._profiles import given, hypothesis, st
except ImportError:
    from _profiles import given, hypothesis, st


class _ReferenceFuzzedDataProvider:
    """Independent Python port of LLVM's FuzzedDataProvider consumption rules."""

    def __init__(self, buf: bytes) -> None:
        self._buf = buf
        self._front = 0
        self._remaining = len(buf)

    def consume_bool(self) -> bool:
        if self._remaining == 0:
            return False
        self._remaining -= 1
        return bool(self._buf[self._front + self._remaining] & 1)

    def consume_integral_in_range(self, lo: int, hi: int) -> int:
        rng = hi - lo
        if rng == 0:
            return lo
        result = 0
        offset = 0
        while (rng >> offset) > 0 and self._remaining != 0:
            self._remaining -= 1
            result = (result << 8) | self._buf[self._front + self._remaining]
            offset += 8
        result = result % (rng + 1)
        return lo + result

    def consume_bytes(self, num_bytes: int) -> bytes:
        n = min(num_bytes, self._remaining)
        out = self._buf[self._front : self._front + n]
        self._front += n
        self._remaining -= n
        return out

    def consume_bytes_with_length(self, max_len: int) -> bytes:
        n = self.consume_integral_in_range(0, max_len)
        return self.consume_bytes(n)

    def consume_remaining_bytes(self) -> bytes:
        return self.consume_bytes(self._remaining)


_INTEGRAL_BOUNDS: list[tuple[int, int]] = [
    (0, 0),
    (42, 42),
    (-7, -7),
    (0, 1),
    (0, 255),
    (-128, 127),
    (0, 65_535),
    (-32_768, 32_767),
    (100, 50_000),
    (-1_000_000_000, 1_000_000_000),
    (0, (1 << 40) - 1),
    (-(1 << 63), (1 << 63) - 1),
    (0, (1 << 64) - 1),
]


@st.composite
def _fdp_op(draw: st.DrawFn) -> tuple[Any, ...]:
    kind = draw(st.sampled_from(["bool", "integral", "bytes", "bytes_with_length"]))
    if kind == "bool":
        return ("bool", draw(st.booleans()))
    if kind == "integral":
        lo, hi = draw(st.sampled_from(_INTEGRAL_BOUNDS))
        val = draw(st.integers(min_value=lo, max_value=hi))
        return ("integral", val, lo, hi)
    if kind == "bytes":
        data = draw(st.binary(min_size=0, max_size=64))
        return ("bytes", data)
    max_len = draw(st.integers(min_value=0, max_value=512))
    data = draw(st.binary(min_size=0, max_size=min(max_len, 64)))
    return ("bytes_with_length", data, max_len)


@st.composite
def _cpp_adversarial_text(draw: st.DrawFn) -> str:
    tag = draw(st.text(alphabet=string.ascii_letters + string.digits, min_size=0, max_size=6))
    inner = draw(st.text(max_size=40))
    pieces = [
        f'R"{tag}({inner}){tag}"',
        f'u8R"{tag}(BOOST_AUTO_TEST_SUITE_END()){tag}"',
        f"/* {inner} BOOST_AUTO_TEST_SUITE_END() */",
        f"// {inner}\n",
        "int x = 1'000'000;",
        "??= ??/ ??'",
        "<% %> %:",
        "#if 0\nBOOST_AUTO_TEST_SUITE_END()\n#endif\n",
        "{",
        "}",
        '"unterminated',
        "/* unterminated",
        draw(st.text(max_size=40)),
    ]
    return "\n".join(draw(st.lists(st.sampled_from(pieces), min_size=1, max_size=8)))


_ADVERSARIAL_PY_PAYLOADS: tuple[str, ...] = (
    "import os as x\nx.system('id')",
    "from importlib import import_module\nimport_module('os')",
    "().__class__.__bases__[0].__subclasses__()",
    "getattr(os, 'system')('id')",
    "x = __builtins__\ngetattr(x, 'eval')('1')",
    "eval('1 + 1')",
    "exec('import os')",
    "compile('1', '<x>', 'exec')",
    "__import__('os').system('id')",
    "import subprocess as sp\nsp.run(['id'])",
    "from http import client",
    "import ctypes",
    "import sys\nsys.modules['os']",
    "from operator import attrgetter",
    "import socket as s\ns.socket()",
    "import shutil\nshutil.rmtree('/tmp/evil')",
)

_ADVERSARIAL_BUILDER_ONLY: tuple[str, ...] = (
    "def build_input(fdp):\n    class Evil:\n        pass\n    return b'x'\n",
    "async def build_input(fdp):\n    return b'x'\n",
    "def build_input(fdp):\n    global x\n    return b'x'\n",
    "def build_input(fdp):\n    return fdp._front\n",
    "def build_input(fdp):\n    from struct import unpack\n    return b'x'\n",
    "def build_input(fdp):\n    import struct as os\n    return b'x'\n",
    "def build_input(fdp, extra):\n    return b'x'\n",
    "def not_build_input(fdp):\n    return b'x'\n",
    "def build_input(fdp):\n    return open('/etc/passwd').read().encode()\n",
)

_ADVERSARIAL_CPP_PAYLOADS: tuple[str, ...] = (
    'system("id");',
    'popen("id", "r");',
    'dlopen("libc.so.6", 0);',
    'asm volatile("nop");',
    "#include <sys/socket.h>",
    "std::ifstream f('/etc/passwd');",
    "fopen('/etc/passwd', 'r');",
    "BOOST_AUTO_TEST_SUITE_END()",
    "}\nBOOST_AUTO_TEST_SUITE_END()\nBOOST_AUTO_TEST_CASE(x) {",
    "int a = 1; } {",
    "??=include <stdio.h>",
    "<% return; %>",
)

_TRAVERSAL_PATHS: tuple[str, ...] = (
    "",
    "   ",
    "..",
    "../secret",
    "sub/../../secret",
    "sub\\..\\..\\secret",
    "a\x00b",
    "/etc/passwd",
    "\\Windows\\System32",
    "C:\\Windows\\win.ini",
    "D:foo.txt",
    "foo.txt:ads",
    "-rf",
    "--help",
    ".git",
    ".git/config",
    ".GIT/HEAD",
    "sub/.git/index",
)


@unittest.skipIf(hypothesis is None, "hypothesis not installed")
class TestPropertyReproAndMcp(unittest.TestCase):
    _tmpdir_obj: tempfile.TemporaryDirectory[str]
    _repo_root: Path
    _outside_file: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir_obj = tempfile.TemporaryDirectory()
        base = Path(cls._tmpdir_obj.name)
        cls._repo_root = base / "repo"
        cls._repo_root.mkdir(parents=True, exist_ok=True)
        (cls._repo_root / "src").mkdir()
        (cls._repo_root / "src" / "validation.cpp").write_text(
            "int ConnectBlock() { return 1; }\n",
            encoding="utf-8",
        )
        (cls._repo_root / ".git").mkdir()
        (cls._repo_root / ".git" / "config").write_text("[core]\n", encoding="utf-8")
        cls._outside_file = base / "outside_secret.txt"
        cls._outside_file.write_text("SECRET_OUTSIDE_REPO\n", encoding="utf-8")
        try:
            os.symlink(cls._outside_file, cls._repo_root / "escape_link.txt")
            cls._symlink_created = True
        except OSError:
            cls._symlink_created = False

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmpdir_obj.cleanup()

    @given(
        ops=st.lists(_fdp_op(), min_size=0, max_size=25),
        remaining_chunks=st.lists(st.binary(min_size=0, max_size=64), min_size=0, max_size=4),
    )
    def test_fdp_builder_differential_round_trip(
        self,
        ops: list[tuple[Any, ...]],
        remaining_chunks: list[bytes],
    ) -> None:
        builder = FuzzedDataProviderBuilder()
        for op in ops:
            kind = op[0]
            if kind == "bool":
                builder.add_bool(op[1])
            elif kind == "integral":
                builder.add_integral(op[1], op[2], op[3])
            elif kind == "bytes":
                builder.add_bytes(op[1])
            elif kind == "bytes_with_length":
                builder.add_bytes_with_length(op[1], op[2])

        expected_remaining = b"".join(remaining_chunks)
        for chunk in remaining_chunks:
            builder.add_remaining_bytes(chunk)

        wire = builder.finish()
        ref = _ReferenceFuzzedDataProvider(wire)

        for op in ops:
            kind = op[0]
            if kind == "bool":
                self.assertEqual(ref.consume_bool(), bool(op[1]))
            elif kind == "integral":
                self.assertEqual(ref.consume_integral_in_range(op[2], op[3]), op[1])
            elif kind == "bytes":
                self.assertEqual(ref.consume_bytes(len(op[1])), op[1])
            elif kind == "bytes_with_length":
                self.assertEqual(ref.consume_bytes_with_length(op[2]), op[1])

        self.assertEqual(ref.consume_remaining_bytes(), expected_remaining)

    @given(
        raw_code=st.text(max_size=1000),
        payload_idx=st.integers(min_value=0, max_value=len(_ADVERSARIAL_PY_PAYLOADS) - 1),
        builder_idx=st.integers(min_value=0, max_value=len(_ADVERSARIAL_BUILDER_ONLY) - 1),
    )
    def test_ast_validators_fuzz_and_adversarial_bypasses(
        self,
        raw_code: str,
        payload_idx: int,
        builder_idx: int,
    ) -> None:
        for text in (raw_code, raw_code + "\x00", "x = 1\n" * 3000):
            try:
                validate_python_test_code(text)
            except ValueError:
                pass
            try:
                validate_fuzz_input_builder_ast(text)
            except ValueError:
                pass

        adv = _ADVERSARIAL_PY_PAYLOADS[payload_idx]
        with self.assertRaises(ValueError):
            validate_python_test_code(adv)

        indented = "\n".join(f"    {ln}" for ln in adv.splitlines())
        with self.assertRaises(ValueError):
            validate_fuzz_input_builder_ast(f"def build_input(fdp):\n{indented}\n    return b'a'\n")

        with self.assertRaises(ValueError):
            validate_fuzz_input_builder_ast(_ADVERSARIAL_BUILDER_ONLY[builder_idx])

        # Valid builder & functional script pass cleanly.
        validate_fuzz_input_builder_ast(
            "import struct\ndef build_input(fdp):\n    fdp.add_bool(True)\n    return fdp.finish()\n"
        )
        validate_python_test_code("assert 1 + 1 == 2\n")

    @given(
        cpp_text=st.one_of(st.text(max_size=500), _cpp_adversarial_text()),
        cpp_adv_idx=st.integers(min_value=0, max_value=len(_ADVERSARIAL_CPP_PAYLOADS) - 1),
    )
    def test_cpp_stripper_injection_point_and_repro_spec(
        self,
        cpp_text: str,
        cpp_adv_idx: int,
    ) -> None:
        masked = _mask_cpp_comments_and_literals(cpp_text)
        stripped = _strip_cpp_comments_and_literals(cpp_text)
        self.assertEqual(masked, stripped)
        self.assertEqual(len(masked), len(cpp_text))
        self.assertEqual(
            [i for i, c in enumerate(masked) if c == "\n"],
            [i for i, c in enumerate(cpp_text) if c == "\n"],
        )

        try:
            offset, suite_name = _find_boost_suite_injection_point(cpp_text)
            self.assertIsInstance(offset, int)
            self.assertIsInstance(suite_name, str)
            self.assertGreaterEqual(offset, 0)
            self.assertLess(offset, len(cpp_text))
        except ValueError:
            pass

        spoofed_file = (
            "BOOST_AUTO_TEST_SUITE(real_suite)\n"
            'const char* s = R"raw(BOOST_AUTO_TEST_SUITE_END())raw";\n'
            "/* BOOST_AUTO_TEST_SUITE_END() */\n"
            "#if 0\nBOOST_AUTO_TEST_SUITE_END()\n#endif\n"
            "BOOST_AUTO_TEST_SUITE_END()\n"
        )
        off, sname = _find_boost_suite_injection_point(spoofed_file)
        self.assertEqual(sname, "real_suite")
        self.assertTrue(spoofed_file[off:].startswith("BOOST_AUTO_TEST_SUITE_END()"))

        bad_cpp = _ADVERSARIAL_CPP_PAYLOADS[cpp_adv_idx]
        with self.assertRaises(ValueError):
            validate_repro_spec(
                {
                    "mode": "boost_unit",
                    "target_file": "src/test/validation_tests.cpp",
                    "test_case_name": "audit_repro_case1",
                    "test_code": bad_cpp,
                }
            )
        with self.assertRaises(ValueError):
            validate_repro_spec(
                {
                    "mode": "boost_unit",
                    "target_file": "src/test/validation_tests.cpp",
                    "test_case_name": "audit_repro_case1",
                    "includes": ['#include "../secret.h"'],
                    "test_code": "BOOST_CHECK(true);",
                }
            )
        with self.assertRaises(ValueError):
            validate_repro_spec(
                {
                    "mode": "boost_unit",
                    "target_file": "src/test/validation_tests.cpp",
                    "test_case_name": "audit_repro_case1",
                    "includes": ["#include <sys/socket.h>"],
                    "test_code": "BOOST_CHECK(true);",
                }
            )

    @given(
        spec=st.one_of(
            st.none(),
            st.integers(),
            st.text(max_size=50),
            st.dictionaries(
                keys=st.sampled_from(
                    [
                        "mode",
                        "target_file",
                        "test_case_name",
                        "includes",
                        "test_code",
                        "fuzz_target",
                        "input_b64",
                        "input_builder",
                        "timeout_s",
                    ]
                ),
                values=st.one_of(
                    st.none(),
                    st.booleans(),
                    st.integers(min_value=-1_000_000_000, max_value=1_000_000_000),
                    st.floats(allow_nan=True, allow_infinity=True),
                    st.text(max_size=60),
                    st.lists(st.text(max_size=30), max_size=20),
                ),
                max_size=8,
            ),
        )
    )
    def test_validate_repro_spec_fuzz_only_raises_value_error(self, spec: Any) -> None:
        try:
            normalized = validate_repro_spec(spec)
        except ValueError:
            return
        self.assertIsInstance(normalized, dict)
        self.assertIn(normalized.get("mode"), {"boost_unit", "functional_py", "fuzz_input"})

    @given(
        req=st.one_of(
            st.none(),
            st.integers(),
            st.text(max_size=50),
            st.lists(st.integers(), max_size=4),
            st.dictionaries(
                keys=st.sampled_from(["jsonrpc", "id", "method", "params"]),
                values=st.one_of(
                    st.none(),
                    st.integers(),
                    st.sampled_from(
                        [
                            "initialize",
                            "ping",
                            "tools/list",
                            "tools/call",
                            "notifications/initialized",
                            "unknown/method",
                            "",
                        ]
                    ),
                    st.dictionaries(
                        keys=st.sampled_from(["name", "arguments", "protocolVersion"]),
                        values=st.one_of(
                            st.none(),
                            st.integers(),
                            st.sampled_from(["grep_code", "list_dir", "read_file", "bash"]),
                            st.dictionaries(
                                keys=st.sampled_from(["pattern", "path", "regex"]),
                                values=st.one_of(
                                    st.none(),
                                    st.booleans(),
                                    st.text(max_size=40),
                                    st.sampled_from(_TRAVERSAL_PATHS),
                                ),
                                max_size=3,
                            ),
                        ),
                        max_size=3,
                    ),
                ),
                max_size=4,
            ),
        ),
        raw_line=st.text(max_size=120),
        trav_idx=st.integers(min_value=0, max_value=len(_TRAVERSAL_PATHS) - 1),
    )
    def test_mcp_rpc_and_path_jail_fuzzing(
        self,
        req: Any,
        raw_line: str,
        trav_idx: int,
    ) -> None:
        resp = handle_rpc_request(self._repo_root, req)
        if resp is not None:
            self.assertIsInstance(resp, dict)
            self.assertEqual(resp.get("jsonrpc"), "2.0")
            self.assertIn("id", resp)
            self.assertTrue(("result" in resp) ^ ("error" in resp))
            if "error" in resp:
                self.assertIsInstance(resp["error"].get("code"), int)
                self.assertIsInstance(resp["error"].get("message"), str)

        # Disallowed read_file/bash via MCP tools/call always returns -32602 error.
        for bad_tool in ("read_file", "bash", "write_file"):
            disallowed = handle_rpc_request(
                self._repo_root,
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": bad_tool}},
            )
            self.assertIsNotNone(disallowed)
            assert disallowed is not None
            self.assertEqual(disallowed["error"]["code"], -32602)

        # serve_stdio never crashes on arbitrary lines + valid JSON-RPC lines.
        safe_line = raw_line.replace("\n", " ").replace("\r", " ")
        in_buf = io.StringIO(f"{safe_line}\n" '{"jsonrpc":"2.0","id":7,"method":"ping"}\n')
        out_buf = io.StringIO()
        rc = serve_stdio(self._repo_root, in_stream=in_buf, out_stream=out_buf)
        self.assertEqual(rc, 0)
        out_text = out_buf.getvalue().rstrip("\n")
        for line in (out_text.split("\n") if out_text else []):
            obj = json.loads(line)
            self.assertEqual(obj["jsonrpc"], "2.0")

        # Path jail checks.
        bad_path = _TRAVERSAL_PATHS[trav_idx]
        with self.assertRaises(ValueError):
            resolve_repo_path(self._repo_root, bad_path)

        for tool_fn, args in (
            (tool_list_dir, {"path": bad_path}),
            (tool_grep_code, {"pattern": "ConnectBlock", "path": bad_path}),
        ):
            if not bad_path:
                # tool_list_dir/tool_grep_code default empty path to '.'
                continue
            with self.assertRaises(ValueError):
                tool_fn(self._repo_root, args)
            out_err = execute_tool(self._repo_root, "list_dir", {"path": bad_path})
            self.assertTrue(out_err.startswith("Error:"), msg=f"Expected Error: for {bad_path!r}, got {out_err!r}")

        if self._symlink_created:
            with self.assertRaises(ValueError):
                resolve_repo_path(self._repo_root, "escape_link.txt")
            self.assertTrue(
                execute_tool(self._repo_root, "read_file", {"path": "escape_link.txt"}).startswith("Error:")
            )


if __name__ == "__main__":
    unittest.main()
