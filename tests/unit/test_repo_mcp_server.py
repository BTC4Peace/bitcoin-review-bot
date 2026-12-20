"""Unit tests for bitcoin_review_bot.repo_mcp_server (read-only stdio MCP server)."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from bitcoin_review_bot.repo_mcp_server import (
    ALLOWED_MCP_TOOLS,
    MAX_RPC_LINE_BYTES,
    SERVER_NAME,
    handle_rpc_request,
    serve_stdio,
)


class RepoMcpServerTests(unittest.TestCase):
    def _make_repo(self, root: Path) -> Path:
        repo = root / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / ".git").mkdir(parents=True)
        (repo / "src" / "net.h").write_text(
            "class CConnman {\n    void ForEachNode();\n};\n",
            encoding="utf-8",
        )
        (repo / "src" / "init.cpp").write_text(
            "void AppInitMain() {\n    connman.ForEachNode();\n}\n",
            encoding="utf-8",
        )
        (repo / ".git" / "config").write_text("secret_git_config_ForEachNode\n", encoding="utf-8")
        return repo

    def test_protocol_lifecycle_and_strict_tool_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_repo(Path(tmp))

            init_resp = handle_rpc_request(
                repo,
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            )
            assert init_resp is not None
            self.assertEqual(init_resp["id"], 1)
            self.assertEqual(init_resp["result"]["serverInfo"]["name"], SERVER_NAME)
            self.assertEqual(init_resp["result"]["protocolVersion"], "2024-11-05")

            # Notifications produce no response
            self.assertIsNone(handle_rpc_request(repo, {"jsonrpc": "2.0", "method": "notifications/initialized"}))

            ping_resp = handle_rpc_request(repo, {"jsonrpc": "2.0", "id": 2, "method": "ping"})
            assert ping_resp is not None
            self.assertEqual(ping_resp["result"], {})

            list_resp = handle_rpc_request(repo, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
            assert list_resp is not None
            names = {t["name"] for t in list_resp["result"]["tools"]}
            self.assertEqual(names, ALLOWED_MCP_TOOLS)
            self.assertEqual(names, {"grep_code", "list_dir"})
            self.assertNotIn("read_file", names)

            # Disallowed tools rejected with -32602
            for bad_tool in ("read_file", "write_file", "run_command", "exec"):
                bad_resp = handle_rpc_request(
                    repo,
                    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": bad_tool, "arguments": {}}},
                )
                assert bad_resp is not None
                self.assertEqual(bad_resp["error"]["code"], -32602)

            # Unknown method rejected with -32601
            unk = handle_rpc_request(repo, {"jsonrpc": "2.0", "id": 5, "method": "resources/list"})
            assert unk is not None
            self.assertEqual(unk["error"]["code"], -32601)

    def test_grep_code_list_dir_and_path_confinement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_repo(Path(tmp))

            grep_resp = handle_rpc_request(
                repo,
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": "grep_code", "arguments": {"pattern": "ForEachNode", "path": "src"}},
                },
            )
            assert grep_resp is not None
            text = grep_resp["result"]["content"][0]["text"]
            self.assertIn("src/net.h:2:", text)
            self.assertIn("src/init.cpp:2:", text)
            self.assertNotIn(".git", text)

            # Regex search
            regex_resp = handle_rpc_request(
                repo,
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {"name": "grep_code", "arguments": {"pattern": r"void\s+AppInit\w+", "regex": True}},
                },
            )
            assert regex_resp is not None
            self.assertIn("src/init.cpp:1:", regex_resp["result"]["content"][0]["text"])

            # Directory listing hides .git
            dir_resp = handle_rpc_request(
                repo,
                {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "list_dir", "arguments": {}}},
            )
            assert dir_resp is not None
            dir_text = dir_resp["result"]["content"][0]["text"]
            self.assertIn("src/", dir_text)
            self.assertNotIn(".git", dir_text)

            # Path traversal and .git access rejected cleanly
            for bad_path in ("../", ".git", "/etc"):
                esc = handle_rpc_request(
                    repo,
                    {
                        "jsonrpc": "2.0",
                        "id": 13,
                        "method": "tools/call",
                        "params": {"name": "list_dir", "arguments": {"path": bad_path}},
                    },
                )
                assert esc is not None
                self.assertIn("Error:", esc["result"]["content"][0]["text"])

    def test_serve_stdio_handles_malformed_and_oversized_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_repo(Path(tmp))
            oversized = "x" * (MAX_RPC_LINE_BYTES + 100)
            in_buf = io.StringIO(
                "{not-json}\n"
                + oversized
                + "\n"
                + json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"})
                + "\n"
            )
            out_buf = io.StringIO()
            rc = serve_stdio(repo, in_stream=in_buf, out_stream=out_buf)
            self.assertEqual(rc, 0)
            lines = [json.loads(ln) for ln in out_buf.getvalue().splitlines() if ln.strip()]
            self.assertEqual(len(lines), 3)
            self.assertEqual(lines[0]["error"]["code"], -32700)
            self.assertEqual(lines[1]["error"]["code"], -32600)
            self.assertEqual(lines[2]["id"], 99)
            self.assertEqual(lines[2]["result"], {})

    def test_subprocess_module_entrypoint_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_repo(Path(tmp))
            src_root = str(Path(__file__).resolve().parents[2] / "src")
            env = dict(os.environ)
            env["PYTHONPATH"] = src_root
            msgs = "\n".join(
                [
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                    json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                    json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {"name": "grep_code", "arguments": {"pattern": "CConnman"}},
                        }
                    ),
                ]
            ) + "\n"
            proc = subprocess.run(
                [sys.executable, "-m", "bitcoin_review_bot.repo_mcp_server", "--repo-root", str(repo)],
                input=msgs,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            resps = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
            self.assertEqual([r["id"] for r in resps], [1, 2, 3])
            self.assertIn("src/net.h:1:", resps[2]["result"]["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
