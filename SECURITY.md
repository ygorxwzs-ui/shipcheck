# Security policy & trust model

## What this skill does with your machine and network

- `scripts/scan.py` and `scripts/report.py` are **offline, stdlib-only** Python. They read the
  target tree you point them at and print findings. No telemetry, no uploads, no dependencies.
- `shipcheck_cli.py` and `scripts/mcp_server.py` are local wrappers around the same scripts.
  The MCP server speaks newline-delimited JSON-RPC over stdin/stdout, reads only the local path
  passed to `shipcheck_scan`, never writes files, and makes no network calls.
- `scripts/summary.py` is offline unless run with `--comment` inside GitHub Actions with a token:
  then it POSTs the Markdown summary to the pull request's issue-comments endpoint on
  `GITHUB_API_URL` (default `https://api.github.com`). It reads the token from `GH_TOKEN` /
  `GITHUB_TOKEN` (the Action passes `github-token`) and never prints it.
- `scripts/live_check.py` and the `anon-get` and `idor` probes send GET requests. GET endpoints
  can still have side effects in a misconfigured application. `webhook-forge` sends a POST and
  **can change application state**: use it only in an isolated test environment with test accounts
  and test payment credentials. All probes require `--confirm-ownership` and authorization.
- Runtime probes may receive sensitive data from the target. Limit queries to known test records;
  responses are read only up to a bounded size, but this does not guarantee that returned data is
  non-sensitive. Avoid passing credentials as command-line arguments on shared machines.
- Runtime probes and live checks do not follow redirects; review and authorize the destination
  separately before testing it. A redirect is not proof that a protected resource is closed.
- The skill never asks for credentials. Database/API keys used by probes belong in your shell
  environment for that run only; the skill does not persist them.
- `examples/vulnerable-app/` is a **deliberately vulnerable fixture** with fake values
  (`example.invalid`, `sk_live_51EXAMPLE…`). It exists so the scanner can be demonstrated
  and tested. Never deploy it, never put real secrets in it.

## Reporting a vulnerability

Found a flaw in the skill or scripts? Please open a private report by email to
**ygorbarbosati@outlook.com** instead of a public issue, with reproduction steps.
Maintainers will acknowledge, fix, and credit you in the release notes unless you prefer otherwise.

## Why automated skill scanners flag this repo

Static skill scanners (e.g. SkillSpector) pattern-match vocabulary. A security-audit skill
necessarily **talks about** `.env` files, service-role keys, webhook forgery, SSRF and
`eval()`, so naive patterns fire on defensive code, tests and docs. The full triage of a
33-finding SkillSpector run (risk 100) — grouping every finding as false positive with
context, plus the few real mitigations applied — is in
[docs/security-scan.md](docs/security-scan.md).
In short: expect scanners to complain; read the triage before deciding.

## Supply-chain hygiene

- Install from this repository at a tagged release when available; inspect `SKILL.md` and
  `scripts/` before first use (they are short — that is deliberate).
- `npx skills add …` downloads from GitHub at install time; pin/audit if your environment
  requires reproducible installs. Manual copy/symlink of a reviewed checkout is equally supported.
- Python dependencies: **runtime scripts use only the standard library.** Tests use only
  `unittest` from the standard library. `pip install .` only needs `setuptools` as the build
  backend; nothing else is downloaded at runtime. The `shipcheck` CLI, MCP server and Action
  can also be used from a checkout without installing anything.
