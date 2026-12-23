#!/usr/bin/env python3
"""ShipCheck MCP server (stdio, newline-delimited JSON-RPC 2.0, stdlib only).

Tools:
  shipcheck_scan    read-only static scan of a local path
  shipcheck_report  render scan findings as the ship/no-ship markdown draft

Run: shipcheck mcp   (or: python scripts/mcp_server.py)
"""
import argparse
import json
import sys
from pathlib import Path

try:
    from . import report as report_mod
    from . import scan as scan_mod
except ImportError:  # executed as a file: python scripts/mcp_server.py
    import report as report_mod
    import scan as scan_mod

VERSION = "1.6.0"
SUPPORTED_PROTOCOLS = {"2024-11-05", "2025-03-26", "2025-06-18"}
DEFAULT_PROTOCOL = "2025-06-18"

TOOLS = [
    {
        "name": "shipcheck_scan",
        "description": (
            "Read-only static scan for launch blockers in a local app/repo "
            "(secrets, public secret env vars, webhook signature gaps, CORS/debug/injection "
            "patterns, env/lockfile drift). Returns signals to verify, not a verdict."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Directory or file to audit (must exist locally)"},
                "includeFixtures": {"type": "boolean",
                                    "description": "Include tests/ and examples/ of the target (default false)"},
                "gitHistory": {"type": "boolean",
                               "description": "Also scan git history diffs for secrets (default false)"},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "shipcheck_report",
        "description": (
            "Render shipcheck_scan findings as the ShipCheck ship/no-ship markdown draft "
            "(static only; runtime checks still required)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"findings": {"type": "array", "items": {"type": "object"}}},
            "required": ["findings"],
            "additionalProperties": False,
        },
    },
]


def _text_result(text, structured=None, is_error=False):
    result = {"content": [{"type": "text", "text": text}], "isError": is_error}
    if structured is not None:
        result["structuredContent"] = structured
    return result


def _counts(findings):
    counts = {"crit": 0, "warn": 0, "info": 0}
    for f in findings:
        if f.get("severity") in counts:
            counts[f["severity"]] += 1
    return counts


def call_tool(name, arguments):
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        return _text_result("arguments must be an object", is_error=True)
    if name == "shipcheck_scan":
        if set(arguments) - {"path", "includeFixtures", "gitHistory"}:
            return _text_result("unknown scan argument", is_error=True)
        if any(key in arguments and not isinstance(arguments[key], bool)
               for key in ("includeFixtures", "gitHistory")):
            return _text_result("includeFixtures and gitHistory must be booleans", is_error=True)
        raw_path = arguments.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            return _text_result("path is required", is_error=True)
        target = Path(raw_path).expanduser()
        if not target.exists():
            return _text_result(f"path does not exist: {raw_path}", is_error=True)
        try:
            findings = scan_mod.scan(target, include_fixtures=bool(arguments.get("includeFixtures", False)))
            if arguments.get("gitHistory"):
                findings += scan_mod.scan_git_history(target)
        except OSError as exc:
            return _text_result(f"scan failed: {exc}", is_error=True)
        findings.sort(key=lambda x: (x["file"], x["line"], x["rule"]))
        counts = _counts(findings)
        summary = (
            f"{len(findings)} signal(s): {counts['crit']} critical, {counts['warn']} warning(s), "
            f"{counts['info']} note(s). Static signals only - confirm with references/checklist.md."
        )
        if arguments.get("gitHistory"):
            summary += " Git history is limited to 300 commits available locally."
        return _text_result(summary + "\n\n" + json.dumps(findings, ensure_ascii=False, indent=2),
                            structured={"findings": findings, "counts": counts})
    if name == "shipcheck_report":
        if set(arguments) - {"findings"}:
            return _text_result("unknown report argument", is_error=True)
        findings = arguments.get("findings")
        if not isinstance(findings, list) or not all(isinstance(f, dict) for f in findings):
            return _text_result("findings must be an array of objects", is_error=True)
        try:
            markdown, has_crit = report_mod.render(findings)
        except (KeyError, TypeError) as exc:
            return _text_result(f"invalid findings: {exc}", is_error=True)
        return _text_result(markdown, structured={"markdown": markdown, "hasCritical": has_crit})
    return _text_result(f"unknown tool: {name}", is_error=True)


def _error(request_id, code, message):
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def handle_message(msg):
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        request_id = msg.get("id") if isinstance(msg, dict) else None
        return _error(request_id, -32600, "Invalid Request")
    method = msg["method"]
    request_id = msg.get("id")
    is_notification = request_id is None
    params = msg.get("params") or {}

    if method == "initialize":
        version = params.get("protocolVersion") if isinstance(params, dict) else None
        result = {
            "protocolVersion": version if isinstance(version, str) and version in SUPPORTED_PROTOCOLS else DEFAULT_PROTOCOL,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "shipcheck", "version": VERSION},
            "instructions": (
                "Audit only apps the user owns or is authorized to test. "
                "Static scan signals are prompts to verify, not verdicts."
            ),
        }
    elif method.startswith("notifications/"):
        return None
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            if is_notification:
                return None
            return _error(request_id, -32602, "Invalid params: tool name is required")
        result = call_tool(params["name"], params.get("arguments"))
    else:
        if is_notification:
            return None
        return _error(request_id, -32601, f"Method not found: {method}")

    if is_notification:
        return None
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def serve(stdin=None, stdout=None):
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for raw in stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = _error(None, -32700, f"Parse error: {exc}")
        else:
            resp = handle_message(msg)
        if resp is not None:
            stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            stdout.flush()
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="ShipCheck MCP server (stdio).")
    ap.parse_args(argv)
    for stream in (sys.stdin, sys.stdout):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8")
            except (OSError, ValueError):
                pass
    return serve()


if __name__ == "__main__":
    sys.exit(main())
