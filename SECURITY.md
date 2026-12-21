# Security policy & trust model

## What this skill does with your machine and network

- `scripts/scan.py` and `scripts/report.py` are **offline, stdlib-only** Python. They read the
  target tree you point them at and print findings. No telemetry, no uploads, no dependencies.
- `scripts/probes.py` and `scripts/live_check.py` make **read-only HTTP requests to the URL you
  pass**, and refuse to run without `--confirm-ownership`. Use them only on apps you own or are
  authorized to test, with test accounts — never against third-party systems.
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
  `unittest` from the standard library. There is nothing to `pip install` for scanning.
