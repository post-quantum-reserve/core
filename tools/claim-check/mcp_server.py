#!/usr/bin/env python3
"""The claim checker as a local MCP server with one read-only tool, over standard input and output.

It speaks MCP 2026-07-28, where every request stands alone, and the older versions that start with
`initialize`. Python standard library only.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from claim_check import Checker, SourceError, listing, render  # noqa: E402

VERSION = "2026-07-28"
OLDER = ("2025-11-25", "2025-06-18")
META = "io.modelcontextprotocol/"
SERVER = {"name": "claim-check", "version": "0.1.0"}
CAPABILITIES = {"tools": {}}
TOOL = {
    "name": "check_claim",
    "description": ("Says what backs a claim about this project: the rule, the Lean statement, how strong the "
                    "evidence is, what is not proved, and a command that checks it without this tool. "
                    "Takes a name such as supply-cap. Call it without a claim to list the names. "
                    "Reads files in this repository only."),
    "inputSchema": {"type": "object", "additionalProperties": False,
                    "properties": {"claim": {"type": "string", "description": "A listed name or a theorem id"}}},
    "annotations": {"readOnlyHint": True, "openWorldHint": False},
}


class RpcError(Exception):
    def __init__(self, code: int, message: str, data: dict | None = None) -> None:
        super().__init__(message)
        self.body = {"code": code, "message": message, **({"data": data} if data else {})}


def call_tool(params: dict) -> dict:
    if params.get("name") != TOOL["name"]:
        raise RpcError(-32602, "Unknown tool")
    arguments = params.get("arguments") or {}
    if not isinstance(arguments, dict) or arguments.keys() - {"claim"} or not isinstance(arguments.get("claim", ""), str):
        return {"content": [{"type": "text", "text": "Pass one text argument, claim, or none."}], "isError": True}
    try:
        checker = Checker()  # Read again each time, so an answer always fits the files as they are now.
        text = render(checker.check(arguments["claim"])) if arguments.get("claim") else listing(checker)
    except SourceError as exc:
        return {"content": [{"type": "text", "text": f"No answer: {exc}"}], "isError": True}
    return {"content": [{"type": "text", "text": text}], "isError": False}


class Server:
    def __init__(self) -> None:
        self.older = False

    def handle(self, message: object) -> dict | None:
        """The reply to one JSON-RPC message, or None for a notification."""
        if not isinstance(message, dict) or not isinstance(message.get("method"), str):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid request"}}
        if "id" not in message:
            return None
        reply = {"jsonrpc": "2.0", "id": message["id"]}
        try:
            params = message.get("params", {})
            if not isinstance(params, dict):
                raise RpcError(-32602, "params must be an object")
            return {**reply, "result": self.result(message["method"], params)}
        except RpcError as exc:
            return {**reply, "error": exc.body}

    def result(self, method: str, params: dict) -> dict:
        meta = params.get("_meta")
        version = meta.get(META + "protocolVersion") if isinstance(meta, dict) else None
        if version is None:
            if method == "initialize":
                self.older = True
                asked = params.get("protocolVersion")
                return {"protocolVersion": asked if asked in OLDER else OLDER[0],
                        "capabilities": CAPABILITIES, "serverInfo": SERVER}
            if not self.older:
                raise RpcError(-32602, f"Missing _meta field {META}protocolVersion")
            if method == "ping":
                return {}
            return self.shared(method, params)
        if version != VERSION:
            raise RpcError(-32022, "Unsupported protocol version", {"supported": [VERSION], "requested": version})
        # Fixed for the life of this process, so a client may keep them for an hour.
        cached = {"ttlMs": 3_600_000, "cacheScope": "public"}
        if method == "server/discover":
            result = {"supportedVersions": [VERSION], "capabilities": CAPABILITIES, **cached}
        else:
            result = self.shared(method, params) | (cached if method == "tools/list" else {})
        return {"resultType": "complete", **result, "_meta": {META + "serverInfo": SERVER}}

    @staticmethod
    def shared(method: str, params: dict) -> dict:
        if method == "tools/list":
            return {"tools": [TOOL]}
        if method == "tools/call":
            return call_tool(params)
        raise RpcError(-32601, "Method not found")


def main() -> None:
    server = Server()
    for line in sys.stdin.buffer:
        if not line.strip():
            continue
        try:
            reply = server.handle(json.loads(line))
        except (ValueError, RecursionError):
            reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        if reply is not None:
            sys.stdout.buffer.write(json.dumps(reply, ensure_ascii=False).encode() + b"\n")
            sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
