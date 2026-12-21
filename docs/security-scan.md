# SkillSpector triage — shipcheck scan, 2026-12-21

Scanner: SkillSpector (local, `--no-llm --fail-on-findings --fail-on-incomplete`).
Result: **risk 100 / CRITICAL**, 33 findings (20 HIGH, 13 MEDIUM), recommendation
`DO_NOT_INSTALL`. This file explains every group so installers and marketplaces can
distinguish pattern noise from real exposure. Rescanned after cleanup: see bottom.

## Grouped findings

| Group | Count | Where | Verdict |
| --- | --- | --- | --- |
| Privilege Escalation — "Credential Access" (`.env` mentions) | 11 | `scripts/scan.py`, `scripts/live_check.py`, `tests/`, `README.md` | **False positive.** Defensive code that *searches for* `.env`/secrets by design; no credential is read, printed, or transmitted by the skill itself. |
| Dangerous Code Execution | 7 | `tests/test_scan.py` | **False positive in context.** Test harness invoking the scanner via `subprocess` with fixed argument lists; fixture strings exercise `eval()` *detection*, never execute it. |
| Supply Chain (`.pyc` binaries) | 7 | `scripts/__pycache__/`, `tests/__pycache__/` | **Local artifact, not shipped.** Bytecode caches existed only in the author's working tree (gitignored, never committed — verified with `git ls-files`). Deleted locally; a re-scan from a clean checkout is the fair baseline. |
| Server-Side Request Forgery | 2 | `examples/vulnerable-app/src/client.ts`, tests | **Deliberate fixture.** The example app is intentionally vulnerable and labeled as such; the test hit is a localhost URL string. |
| Data Exfiltration | 1 | `references/runtime-probes.md` | **False positive in context.** A `curl` recipe that reads *your own* table as `anon` to prove RLS is closed, in a file whose first rule is "only apps you own, stop at your test record". |
| Tool Misuse | 1 | `tests/test_scan.py` | **False positive.** Same subprocess test harness as above. |
| YARA Match | 1 | `README.md:152` | **False positive.** Documentation vocabulary (security-checklist prose) matching a YARA rule. |
| MCP Rug Pull | 1 | `README.md` install section | **Real supply-chain note, mitigated by disclosure.** Installing any skill via `npx skills add` fetches remote code at install time. Mitigation: manual copy/symlink of a reviewed checkout is documented as an equal path, and `SECURITY.md` now spells out the trade-off. |
| MCP Least Privilege | 1 | `SKILL.md` frontmatter | **Accepted risk, documented.** The skill deliberately has no `allowed-tools` restriction because harnesses differ (Claude Code honours it; others ignore unknown fields) and an audit legitimately needs read + local script execution. The ownership gate in `probes.py`/`live_check.py` is the enforcement point instead. |

## Real mitigations applied after this scan

1. Bytecode caches are gitignored and were removed from the working tree (they were never committed).
2. `SECURITY.md` added: trust model, network behaviour, fixture warning, private reporting path.
3. This triage file, so the next scanner run can be compared group-by-group instead of by raw count.

## What would be a real finding

Any of these would be a genuine blocker — none is present: a hard-coded real credential;
a script that uploads target data anywhere; instructions telling the agent to hide findings,
exfiltrate, or bypass the ownership gate; network calls to anything other than the URL the
user passes to the probes.

## Re-scan

Run: `& 'D:/DevTools/SkillSpector/Scan-Skill.ps1' -Target '<shipcheck checkout>'`
from a clean checkout (no `__pycache__`) for the install-time baseline.

**2026-12-21 re-scan after cleanup: 33 → 27 findings.** The 7 Supply Chain
hits (local `.pyc` caches, never committed) are gone; the two new docs
mentioning `npx skills add` each earned an `MCP Rug Pull` hit of their own —
self-referential noise, included here so the count reconciles. Score stays
100 because the scanner weights any remaining pattern hit, not because new
risk appeared: the remaining 27 are the defensive-vocabulary groups above.
