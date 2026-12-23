#!/usr/bin/env python3
"""ShipCheck CLI entry point (stdlib only).

    shipcheck <path> [scan flags]                 # same as: shipcheck scan <path>
    shipcheck scan <path> [--json|--sarif] [--strict] [--fail-on crit|warn|info|none]
    shipcheck report <findings.json | ->
    shipcheck probes ...                          # requires --confirm-ownership
    shipcheck live <url> --confirm-ownership
    shipcheck mcp                                 # MCP server over stdio
"""
import sys

try:  # installed package: scripts/ is mapped to the shipcheck package
    from shipcheck import live_check, mcp_server, probes, report, scan
except ImportError:  # running from a checkout: shipcheck_cli.py next to scripts/
    from scripts import live_check, mcp_server, probes, report, scan

USAGE = """ShipCheck - pre-launch static triage for vibe-coded apps

Usage:
  shipcheck <path> [scan flags]        Static scan (same as: shipcheck scan <path>)
  shipcheck scan <path> [flags]        --json | --sarif | --strict | --fail-on crit|warn|info|none
                                       --include-fixtures | --git-history
  shipcheck report <findings.json | -> Markdown ship/no-ship draft from scan JSON
  shipcheck probes ...                 Runtime probes (requires --confirm-ownership)
  shipcheck live <url>                 Live header/exposure check (requires --confirm-ownership)
  shipcheck mcp                        Read-only MCP server over stdio (tools: shipcheck_scan, shipcheck_report)

Static signals are prompts to verify, not verdicts. Runtime checks stay in references/checklist.md.
"""

SUBCOMMANDS = {
    "scan": scan.main,
    "report": report.main,
    "probes": probes.main,
    "live": live_check.main,
    "mcp": mcp_server.main,
}


def _utf8_stdio():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8")
            except (OSError, ValueError):
                pass


def main(argv=None):
    _utf8_stdio()
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("-h", "--help"):
        print(USAGE)
        return 0
    if argv and argv[0] in SUBCOMMANDS:
        return SUBCOMMANDS[argv[0]](argv[1:]) or 0
    return scan.main(argv) or 0


if __name__ == "__main__":
    sys.exit(main())
