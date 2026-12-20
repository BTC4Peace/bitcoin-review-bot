"""Minimal pure-stdlib read-only MCP stdio server exposing grep_code and list_dir.

Wraps the path-jailed, symlink-safe, ReDoS-isolated tools in `bitcoin_review_bot.tools`
so read-only `agy_cli` sessions can search and list repository files without enabling
shell commands (`command(*)` stays denied).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, TextIO

from bitcoin_review_bot.tools import TOOL_SPECS, execute_tool

SERVER_NAME = "bitcoin_repo_ro"
SERVER_VERSION = "1.0.0"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"
ALLOWED_MCP_TOOLS: frozenset[str] = frozenset({"grep_code", "list_dir"})
MAX_RPC_LINE_BYTES = 1_048_576


def _build_mcp_tool_definitions() -> list[dict[str, Any]]:
    tools: list[dict[str, Any]] = []
    for spec in TOOL_SPECS:
        name = str(spec.get("name") or "")
        if name not in ALLOWED_MCP_TOOLS:
            continue
        tools.append(
            {
                "name": name,
                "description": str(spec.get("description") or ""),
                "inputSchema": {
                    "type": "object",
                    "properties": dict(spec.get("properties") or {}),
                    "required": list(spec.get("required") or []),
                },
            }
        )
    return tools


def handle_rpc_request(repo_root: Path, request: Any) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 MCP request; return None for notifications."""
    if not isinstance(request, dict):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid Request: expected JSON object"},
        }

    req_id = request.get("id")
    method = request.get("method")
    is_notification = "id" not in request or req_id is None

    if not isinstance(method, str) or not method:
        if is_notification:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32600, "message": "Invalid Request: missing method"},
        }

    if method.startswith("notifications/"):
        return None

    params = request.get("params")
    if params is None:
        params = {}
    elif not isinstance(params, dict):
        if is_notification:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32602, "message": "Invalid params: expected JSON object"},
        }

    if method == "initialize":
        client_proto = params.get("protocolVersion")
        proto = (
            client_proto.strip()
            if isinstance(client_proto, str) and client_proto.strip()
            else DEFAULT_PROTOCOL_VERSION
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"tools": _build_mcp_tool_definitions()},
        }

    if method == "tools/call":
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or tool_name not in ALLOWED_MCP_TOOLS:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32602,
                    "message": f"Tool not allowed or unknown: {tool_name!r}",
                },
            }
        raw_args = params.get("arguments")
        if raw_args is None:
            raw_args = {}
        elif not isinstance(raw_args, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32602,
                    "message": "Tool arguments must be a JSON object",
                },
            }
        output = execute_tool(repo_root, tool_name, raw_args)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": output}],
                "isError": False,
            },
        }

    if is_notification:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(
    repo_root: Path,
    *,
    in_stream: TextIO | None = None,
    out_stream: TextIO | None = None,
) -> int:
    """Run line-delimited JSON-RPC 2.0 MCP loop until EOF."""
    resolved_root = Path(repo_root).resolve()
    if not resolved_root.is_dir():
        return 2

    reader = in_stream if in_stream is not None else sys.stdin
    writer = out_stream if out_stream is not None else sys.stdout

    while True:
        raw_line = reader.readline(MAX_RPC_LINE_BYTES + 1)
        if not raw_line:
            break
        if len(raw_line.encode("utf-8", errors="replace")) > MAX_RPC_LINE_BYTES:
            # Drain remainder of oversized line so next message aligns cleanly.
            while not raw_line.endswith("\n"):
                chunk = reader.readline(MAX_RPC_LINE_BYTES)
                if not chunk:
                    break
                raw_line = chunk
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Request line exceeds size limit"},
            }
            writer.write(json.dumps(err_resp, ensure_ascii=False) + "\n")
            writer.flush()
            continue

        stripped = raw_line.strip()
        if not stripped:
            continue

        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            }
            writer.write(json.dumps(err_resp, ensure_ascii=False) + "\n")
            writer.flush()
            continue

        response = handle_rpc_request(resolved_root, payload)
        if response is not None:
            writer.write(json.dumps(response, ensure_ascii=False) + "\n")
            writer.flush()

    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bitcoin-repo-mcp-server",
        description="Read-only MCP stdio server exposing grep_code and list_dir.",
    )
    parser.add_argument(
        "--repo-root",
        required=True,
        help="Absolute path to the read-only repository root.",
    )
    args = parser.parse_args(argv)
    return serve_stdio(Path(args.repo_root))


if __name__ == "__main__":
    raise SystemExit(main())
