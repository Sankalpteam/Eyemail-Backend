"""The MCP server, small enough to read in one sitting.

It speaks the part of the protocol an assistant needs: initialize, tools/list, tools/call.
JSON-RPC over HTTP POST, answering with plain JSON. No SDK, on purpose: the official one
needs a newer pydantic than the mailbox runs on, and upgrading pydantic under a working
mail service to add a feature is a trade I would not make.

One address per person: /mcp/<token>. The token is theirs, is shown in Settings, and can be
revoked there. Nothing here reaches a mailbox without one.
"""

import json
import time

from mcp.registry import load_tools

PROTOCOL_VERSION = "2025-06-18"

_tools = None


def tools():
    global _tools
    if _tools is None:
        _tools = load_tools()
    return _tools


def _by_name(name):
    for tool in tools():
        if tool["name"] == name:
            return tool
    return None


def _result(req_id, result):
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _error(req_id, code, message):
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


async def handle(payload, ctx):
    """One JSON-RPC request in, one answer out.

    `ctx` is built by the caller from the token: who this is, and the handful of mailbox
    reads the tools are allowed to do. A tool never touches the database itself.
    """
    if not isinstance(payload, dict):
        return _error(None, -32600, "Invalid request")

    method = payload.get("method")
    req_id = payload.get("id")
    params = payload.get("params") or {}

    if method == "initialize":
        asked = str(params.get("protocolVersion") or "")
        known = {"2024-11-05", "2025-03-26", "2025-06-18"}
        return _result(req_id, {
            # Echo a version the client offered when it is one we speak, so it does not
            # give up after a handshake it did not understand.
            "protocolVersion": asked if asked in known else PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "eyemail", "version": "1.0.0"},
        })

    # Notifications carry no id and expect no answer.
    if req_id is None and isinstance(method, str) and method.startswith("notifications/"):
        return None

    if method == "ping":
        return _result(req_id, {})

    if method == "tools/list":
        return _result(req_id, {"tools": [
            {"name": t["name"], "description": t["description"], "inputSchema": t["inputSchema"]}
            for t in tools()
        ]})

    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        tool = _by_name(name)
        if not tool:
            return _error(req_id, -32602, f"Unknown tool: {name}")
        if not isinstance(args, dict):
            return _error(req_id, -32602, "arguments must be an object")
        try:
            text = await tool["run"](ctx, args)
        except Exception as exc:  # a tool failing must not take the server down
            print(f"[mcp] {name} failed: {exc}", flush=True)
            return _result(req_id, {
                "content": [{"type": "text", "text": f"That did not work: {exc}"}],
                "isError": True,
            })
        return _result(req_id, {"content": [{"type": "text", "text": str(text)}]})

    return _error(req_id, -32601, f"Unknown method: {method}")


def describe():
    """A plain list of what this server offers, for the Connections screen."""
    return [{"name": t["name"], "description": t["description"]} for t in tools()]


def started_at():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
