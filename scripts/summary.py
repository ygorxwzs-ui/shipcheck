#!/usr/bin/env python3
"""CI gate + GitHub summary/comment for ShipCheck scan findings.

    python scripts/summary.py findings.json --fail-on crit [--comment]

Exit: 0 if no finding meets the threshold, 1 if it does, 2 on unreadable input.
Inside GitHub Actions it also writes the run summary (GITHUB_STEP_SUMMARY), step
outputs (GITHUB_OUTPUT) and, with --comment, a PR comment using GH_TOKEN.
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

ORDER = {"info": 1, "warn": 2, "crit": 3}
COMMENT_MARKER = "<!-- shipcheck-action -->"
MAX_TABLE_ROWS = 50
MAX_COMMENT_CHARS = 60000


def _esc(value):
    return str(value).replace("|", "\\|").replace("\n", " ")


def counts(findings):
    c = {"crit": 0, "warn": 0, "info": 0}
    for f in findings:
        if f.get("severity") in c:
            c[f["severity"]] += 1
    return c


def render_markdown(findings, title="ShipCheck"):
    c = counts(findings)
    if c["crit"]:
        verdict = "NO-SHIP (static critical findings)"
    elif c["warn"]:
        verdict = "REVIEW (warnings only)"
    else:
        verdict = "No critical or warning signals found"
    lines = [
        COMMENT_MARKER,
        f"## {title} - static scan",
        f"**{verdict}** - {c['crit']} critical, {c['warn']} warning(s), {c['info']} note(s)",
        "",
    ]
    if findings:
        lines += ["| Severity | Rule | Location | Signal |", "|---|---|---|---|"]
        for f in findings[:MAX_TABLE_ROWS]:
            loc = f"{f.get('file', '?')}:{f.get('line', 0)}"
            lines.append(
                f"| {_esc(f.get('severity', '?'))} | {_esc(f.get('category', ''))}/{_esc(f.get('rule', ''))} "
                f"| `{_esc(loc)}` | {_esc(f.get('message', ''))} |"
            )
        if len(findings) > MAX_TABLE_ROWS:
            lines.append(f"| ... | | | {len(findings) - MAX_TABLE_ROWS} more finding(s) in the JSON output |")
    lines += [
        "",
        "_Static signals only - confirm each one with the matching runtime check in "
        "`references/checklist.md` before fixing or declaring ship._",
    ]
    return "\n".join(lines)


def should_fail(findings, fail_on):
    if fail_on == "none":
        return False
    threshold = ORDER[fail_on]
    return any(ORDER.get(f.get("severity"), 0) >= threshold for f in findings)


def _pr_number():
    env = os.environ.get("PR_NUMBER", "")
    if env.isdigit():
        return int(env)
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if event_path and Path(event_path).is_file():
        try:
            event = json.loads(Path(event_path).read_text(encoding="utf-8"))
            number = (event.get("pull_request") or {}).get("number")
            if isinstance(number, int):
                return number
        except (OSError, ValueError, AttributeError):
            pass
    return None


def post_comment(body):
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    repo = os.environ.get("GITHUB_REPOSITORY")
    pr = _pr_number()
    if not (token and repo and pr):
        return False
    api = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    req = urllib.request.Request(
        f"{api}/repos/{repo}/issues/{pr}/comments",
        data=json.dumps({"body": body[:MAX_COMMENT_CHARS]}).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
            "User-Agent": "shipcheck-action",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return 200 <= resp.status < 300
    except (urllib.error.URLError, OSError) as exc:
        print(f"shipcheck: could not comment on PR #{pr}: {exc}", file=sys.stderr)
        return False


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8")
            except (OSError, ValueError):
                pass
    ap = argparse.ArgumentParser(description="ShipCheck CI summary, PR comment and severity gate.")
    ap.add_argument("findings", help="JSON file with scan findings, or - for stdin")
    ap.add_argument("--fail-on", choices=["crit", "warn", "info", "none"], default="crit",
                    help="Exit 1 if any finding has this severity or higher (default: crit)")
    ap.add_argument("--comment", action="store_true", help="Post the summary as a PR comment when in a PR context")
    ap.add_argument("--title", default="ShipCheck")
    a = ap.parse_args(argv)

    try:
        raw = sys.stdin.read() if a.findings == "-" else Path(a.findings).read_text(encoding="utf-8")
        findings = json.loads(raw)
        if not isinstance(findings, list):
            raise ValueError("findings JSON must be a list")
        if any(
            not isinstance(f, dict)
            or not isinstance(f.get("severity"), str)
            or f["severity"] not in ORDER
            for f in findings
        ):
            raise ValueError("each finding must have a valid severity")
    except (OSError, ValueError) as exc:
        print(f"shipcheck: cannot read findings: {exc}", file=sys.stderr)
        return 2

    c = counts(findings)
    markdown = render_markdown(findings, a.title)
    print(markdown)

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(markdown + "\n")
    output_path = os.environ.get("GITHUB_OUTPUT")
    if output_path:
        with open(output_path, "a", encoding="utf-8") as fh:
            fh.write(f"findings={len(findings)}\ncritical={c['crit']}\n"
                     f"warnings={c['warn']}\nnotes={c['info']}\n")
    if a.comment and post_comment(markdown):
        print(f"shipcheck: commented on PR #{_pr_number()}", file=sys.stderr)
    return 1 if should_fail(findings, a.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
