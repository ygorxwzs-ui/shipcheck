<div align="center">

<img src="assets/banner.png" alt="ShipCheck by Ygor Barbosa. A scanner reveals code inside a cargo container. Ship it only if it is safe to ship." width="100%">

[![GitHub stars](https://img.shields.io/github/stars/ygorxwzs-ui/shipcheck?style=flat&color=f59e0b)](https://github.com/ygorxwzs-ui/shipcheck/stargazers)
[![GitHub forks](https://img.shields.io/github/forks/ygorxwzs-ui/shipcheck?style=flat&color=6366f1)](https://github.com/ygorxwzs-ui/shipcheck/forks)
[![Last commit](https://img.shields.io/github/last-commit/ygorxwzs-ui/shipcheck?style=flat&color=10b981)](https://github.com/ygorxwzs-ui/shipcheck/commits/main/)
[![Open issues](https://img.shields.io/github/issues/ygorxwzs-ui/shipcheck?style=flat&color=0ea5e9)](https://github.com/ygorxwzs-ui/shipcheck/issues)
![License MIT](https://img.shields.io/badge/license-MIT-a21336?style=flat)
![Agent Skills](https://img.shields.io/badge/Agent%20Skills-open%20standard-111111?style=flat)

**Works with:** Claude Code · Codex · OpenCode · Hermes Agent · Cursor · GitHub Copilot · Cline · Windsurf · Gemini CLI · Amp · Goose — one `SKILL.md` folder, every harness. [Install in your agent ↓](#quick-start)

</div>

---

## What it does

Your vibe-coded app looks done. ShipCheck helps you collect evidence for a launch decision.

It audits the trust boundaries AI generators skip: whose data the database actually exposes,
which key shipped to the browser, whether the payment webhook is real, whether user A's
record opens for user B, and whether a fresh clone even runs. Read-only by default, test
accounts only, no real user data touched.

| Manual gate | Evidence to collect (not proven by the static scan alone) |
| --- | --- |
| Database closed | RLS/rules hold when called as `anon` with the public frontend key |
| No secret in the client | No `service_role`/`sk_live`/private key in browser code, bundle, or git history |
| Two-account test | User B cannot read or edit user A's record (IDOR/BOLA) |
| No privilege/payment forgery | `role`/`plan` tampering and unsigned webhooks change nothing |
| Abuse bounded | Login and every paid endpoint have rate limits and caps |
| Fresh clone runs | Install from lockfile, build, and boot with only documented env vars |

**Not a pentest. Not a compliance audit. A pre-launch triage you can rerun in minutes.**

## Quick start

Choose the surface that fits your workflow:

- **Local CLI:** `pip install .`, then `shipcheck scan path/to/your-app --json`.
- **GitHub Action:** add the [workflow below](#3-cli-github-action-and-mcp-server).
- **Agent skill or MCP:** install the skill below or configure the MCP server.

The static scan is a triage, not proof that authorization, payments or runtime behavior are safe.

### 1. Install the skill

With the [Skills CLI](https://github.com/vercel-labs/skills) (Node.js 22.20+):

```sh
npx skills add ygorxwzs-ui/shipcheck
```

Manual install — copy/symlink this folder into your agent's skills directory:

| Agent / harness | Global install | Project install |
| --- | --- | --- |
| [Claude Code](https://docs.anthropic.com/en/docs/claude-code/skills) | `~/.claude/skills/shipcheck/` | `.claude/skills/shipcheck/` |
| [Codex](https://developers.openai.com/codex/skills) | `~/.agents/skills/shipcheck/` | `.agents/skills/shipcheck/` |
| [OpenCode](https://opencode.ai/docs/skills/) | `~/.config/opencode/skills/shipcheck/` | `.opencode/skills/shipcheck/` |
| [Hermes Agent](https://hermesagent.com/docs/user-guide/features/skills) | `~/.hermes/skills/shipcheck/` (or `~/.agents/skills` via `external_dirs`) | `.hermes/skills/shipcheck/` · `.agents/skills/shipcheck/` |
| [Cursor](https://docs.cursor.com/context/skills) | `~/.cursor/skills/shipcheck/` or `~/.agents/skills/shipcheck/` | `.cursor/skills/shipcheck/` · `.agents/skills/shipcheck/` |
| [GitHub Copilot](https://code.visualstudio.com/docs/agent-customization/agent-skills) | `~/.copilot/skills/shipcheck/` or `~/.agents/skills/shipcheck/` | `.github/skills/shipcheck/` |
| [Cline](https://docs.cline.bot/customization/skills) | `~/.cline/skills/shipcheck/` | `.cline/skills/shipcheck/` |
| [Windsurf](https://docs.windsurf.com/windsurf/cascade/skills) | `~/.codeium/windsurf/skills/shipcheck/` | `.windsurf/skills/shipcheck/` |
| [Gemini CLI](https://geminicli.com/docs/cli/skills/) | `~/.gemini/skills/shipcheck/` or `~/.agents/skills/shipcheck/` | `.gemini/skills/shipcheck/` · `.agents/skills/shipcheck/` |
| **Amp, Goose, Pi, Zed & 40+ via Skills CLI** | `~/.agents/skills/shipcheck/` | `.agents/skills/shipcheck/` |

### 2. (Optional) Run the static scanner first

Stdlib-only, no network:

```sh
python scripts/scan.py path/to/your-app
python scripts/scan.py path/to/your-app --json   # for automation
```

```console
$ python scripts/scan.py ./my-app
./my-app/.env:0 [crit] (segredo/env-committed) Arquivo .env encontrado no alvo: …
./my-app/src/supabaseClient.ts:3 [crit] (segredo/public-secret-env) Variável pública com nome de segredo …
./my-app/src/api.ts:12 [warn] (http/hardcoded-localhost) URL localhost hardcoded …

3 sinal(is). Confirme cada um com o teste correspondente em references/checklist.md.
```

Flags are prompts to verify, never verdicts. Suppress a justified line with a trailing
`shipcheck:allow` comment.

### 3. CLI, GitHub Action, and MCP server

The same stdlib-only scanner also ships as an installable CLI, a GitHub Action, and a read-only MCP server.

**CLI** (Python 3.10+, from a clone):

```sh
pip install .
shipcheck path/to/your-app                       # same as: shipcheck scan path/to/your-app
shipcheck scan path/to/your-app --json           # for automation
shipcheck scan path/to/your-app --fail-on crit   # exit 1 only on critical findings: crit|warn|info|none
shipcheck scan path/to/your-app --sarif > shipcheck.sarif
shipcheck report findings.json                   # Markdown ship/no-ship draft
```

`shipcheck probes ...` and `shipcheck live <url>` wrap the runtime checks below and still require `--confirm-ownership`.
`live --strict` exits 2 for incomplete coverage (including redirects, failed requests and
responses truncated at 8,000 bytes), 1 for warnings or critical signals on a complete run,
and 0 otherwise. An initial request failure exits 3. Check `coverage` entries in the output.
`shipcheck mcp` starts the MCP server over stdio.

If any scan target does not exist, the CLI exits with code 2 instead of reporting a clean scan.
Select a real path as the target. Links outside the selected tree stop the scan;
internal directory links are not traversed. Scan a stable checkout, since files can
change between enumeration and reading.
SARIF paths are relative to the Git root, or to the selected folder outside Git.
Separate roots produce separate runs. Project and history signals have no source
location; file-level signals omit the line. GitHub may not display unlocated results.

Each `package.json` uses the nearest JS lockfile inside the scan. npm workspace
entries are compared by package path. For adjacent Yarn and pnpm locks, the scan
only looks for dependency names. Shared Yarn/pnpm layouts and ambiguous lockfiles
produce `lockfile-unverified`. This check does not verify versions or integrity.

**GitHub Action** - add `.github/workflows/shipcheck.yml`:

```yaml
name: shipcheck
on: [pull_request]
permissions:
  contents: read
  pull-requests: write
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ygorxwzs-ui/shipcheck@main
        with:
          fail-on: crit          # crit | warn | info | none
          # include-fixtures: "true"
          # git-history: "true"
          # comment: "false"     # default "true": adds a PR comment on pull_request runs
```

The Action writes the job summary, exposes `findings`, `critical`, and `warnings` outputs, comments on the PR
when a token can post, and fails the job when a finding meets `fail-on`. On fork PRs the automatic token is
read-only, so set `comment: "false"` if you don't want the comment step to warn. Pin a release tag instead of
`@main` for reproducible CI once a tag exists.

Inputs: `path` (default `.`), `fail-on` (default `crit`), `include-fixtures`, `git-history`, `comment`
(default `true`), `github-token`. Outputs: `findings`, `critical`, `warnings`.

The history scan checks at most 300 commits available in the local clone. A shallow checkout
contains less history, and an unavailable or failed Git scan returns an error rather than a clean result.
The static scan excludes `node_modules`, `.git`, `dist`, `build`, `target`, `.next`, Python
virtual environments and, by default, top-level tests and examples. Scan build artifacts separately.

**MCP server** (stdio, newline-delimited JSON-RPC, read-only):

```sh
shipcheck mcp
# or without installing: python scripts/mcp_server.py
```

```json
{
  "mcpServers": {
    "shipcheck": { "command": "shipcheck", "args": ["mcp"] }
  }
}
```

- `shipcheck_scan` - `{"path": "C:/path/to/app", "includeFixtures": false, "gitHistory": false}` returns
  findings plus severity counts. The path must exist on the machine running the server.
- `shipcheck_report` - `{"findings": [...]}` returns the Markdown ship/no-ship draft and `hasCritical`.

The server never writes files or makes network calls.

### Runtime probes (your own app, test accounts only)

```sh
# database as anon — must come back closed
python scripts/probes.py anon-get --url "$SUPABASE_URL/rest/v1/pacientes?select=*" --apikey "$ANON_KEY" --confirm-ownership
# two-account IDOR — B must be refused on A's record
python scripts/probes.py idor --base http://localhost:8080 --path /api/pacientes/{id} \
  --id-do-a 1 --token-a "$TOKEN_A" --token-b "$TOKEN_B" --confirm-ownership
# forged webhook — must be rejected
python scripts/probes.py webhook-forge --url http://localhost:8080/api/webhooks/stripe \
  --payload '{"type":"checkout.session.completed"}' --confirm-ownership
```

Runtime probes refuse to run without `--confirm-ownership`. The forged-webhook probe sends a
POST and can change state: use an isolated test environment and test payment credentials.
HTTP status alone is not proof that an IDOR exists or that a system is secure. Full recipes:
[references/runtime-probes.md](references/runtime-probes.md).

### 4. Give it a target

```text
Use shipcheck on this repo. It is mine. Read-only audit, test accounts A/B are in the notes.
Give me ship or no-ship with evidence per blocker.
```

```text
Use o shipcheck nesse meu app antes de eu lançar. Só leitura, não mexa em nada,
e me diz ship ou no-ship com a prova de cada problema.
```

## How it works

```text
Scope -> Static scan -> Fresh-clone run -> DB exposure -> Two-account authz
      -> Privilege/payment forgery -> Secrets -> Abuse/cost -> Verdict
```

Full check recipes (how to test, what failure looks like, smallest fix):
[references/checklist.md](references/checklist.md) ·
Report format: [references/report-template.md](references/report-template.md)

## Documentation

| File | Purpose |
| --- | --- |
| [SKILL.md](SKILL.md) | Triggers, safety rules, workflow, verdict rules. |
| [references/checklist.md](references/checklist.md) | The 15 launch-blocker checks with test recipes and fixes. |
| [references/report-template.md](references/report-template.md) | Ship/no-ship report format + shareable summary. |
| [scripts/scan.py](scripts/scan.py) | Stdlib-only static scanner (secrets, env, injection sinks, webhooks…), `--fail-on`/`--sarif`/`--json`. |
| [scripts/report.py](scripts/report.py) | Turns scanner JSON into a ship/no-ship report draft. |
| [shipcheck_cli.py](shipcheck_cli.py) | `shipcheck` CLI entry point (`scan`, `report`, `probes`, `live`, `mcp`). |
| [pyproject.toml](pyproject.toml) | Package metadata; `pip install .` provides the `shipcheck` command. |
| [action.yml](action.yml) | Composite GitHub Action: summary, PR comment, outputs, severity gate. |
| [scripts/summary.py](scripts/summary.py) | CI gate + Markdown summary/PR comment helper used by the Action. |
| [scripts/mcp_server.py](scripts/mcp_server.py) | Read-only MCP server over stdio (`shipcheck_scan`, `shipcheck_report`). |
| [scripts/probes.py](scripts/probes.py) | Safe runtime probes (anon read, two-account IDOR, forged webhook) — ownership flag required. |
| [scripts/live_check.py](scripts/live_check.py) | Black-box checks on the deployed app: headers, cookies, CORS, exposed `.env`/`.git`/debug. |
| [templates/AGENTS.md](templates/AGENTS.md) | Prevention rules to copy into your project so the AI writes it safe from the start. |
| [references/sources.md](references/sources.md) | Sources and inspiration (vibe-check, Cloudflare security-audit-skill, vibe-shield, OWASP). |
| [references/runtime-probes.md](references/runtime-probes.md) | Safe runtime probe recipes (anon DB read, two-account IDOR, forged webhook). |
| [examples/vulnerable-app](examples/vulnerable-app/README.md) | Deliberately vulnerable sample app + expected findings. |
| [tests/test_scan.py](tests/test_scan.py) | Scanner and report regression tests. |
| [tests/test_cli.py](tests/test_cli.py) | CLI, summary/Action helper, and MCP server tests. |
| [SECURITY.md](SECURITY.md) | Trust model: what the scripts do, network behaviour, how to report a flaw. |
| [docs/security-scan.md](docs/security-scan.md) | SkillSpector triage — why a security scanner flags this repo, group by group. |

## Roadmap

Proposals, not shipped features:

- [ ] Hosted fresh-clone runner (isolated sandbox per audit)
- [ ] Supabase/Firebase rule probes as a first-class check
- [ ] Fix-PR generation per blocker (smallest-diff patches)
- [ ] Before/after public case studies with real (sanitized) audits

## Version

**1.6.0 — 2026-12-23:** CI and agent distribution — installable `shipcheck` CLI (`scan`, `report`, `probes`, `live`, `mcp`), `--fail-on crit|warn|info|none` severity gate, composite GitHub Action (`action.yml`: job summary, PR comment, outputs, gate), read-only MCP stdio server (`scripts/mcp_server.py`: `shipcheck_scan`, `shipcheck_report`), and install/CLI/MCP tests.

**1.5.0 — 2026-12-21:** missing-principle batch — SSRF egress, CSRF on cookie auth, weak password hashing, anti-slopsquatting (deps must be in the lockfile), fail-closed route inventory, git-history secret scan (`scan.py --git-history`), and independent second verification before a blocker carries the verdict.

**1.4.0 — 2026-12-20:** improvements from reference repos (benavlabs/vibe-check, Cloudflare security-audit-skill, vibe-shield): black-box live checks (`scripts/live_check.py` — headers/cookies/CORS/exposed paths), SARIF output (`scan.py --sarif`), coverage ledger in reports, prompt-injection guard, mini threat-model step, prevention template (`templates/AGENTS.md`), skill eval scenarios and a sources page.

**1.3.0 — 2026-12-20:** executable runtime probes (`scripts/probes.py`, ownership-gated), scanner v3 rules (eval/pickle/yaml sinks, framework debug, CORS origin reflection, TLS-off), per-line `shipcheck:allow` suppression, and webhook detection scoped to route handlers (fewer false positives).

**1.2.0 — 2026-12-20:** scanner v2 (TLS-off, hardcoded password, source maps, CORS wildcards, env×`.env.example` diff, fixture-aware skipping), report generator (`scripts/report.py`), safe runtime-probe recipes, and a deliberately vulnerable example app with expected findings.

## Contributing

Issues and pull requests are welcome. Explain the problem and keep each change focused.
ShipCheck is MIT-licensed and does not require a CLA.

When contributing a scanner rule, add a positive fixture and a negative or ambiguous fixture
in `tests/test_scan.py`; assert the rule ID and severity where applicable. Document the rule's
limits and avoid including real secrets or user data.

---

**Found it useful?** [Give ShipCheck a star](https://github.com/ygorxwzs-ui/shipcheck/stargazers) — it helps the next vibe coder find it before their launch leaks.
Ship safe. 🚢

## Support

<div align="center">

[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-FFDD00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=black)](https://buymeacoffee.com/ygorxwzs0)
[![GitHub Sponsors](https://img.shields.io/badge/-GitHub%20Sponsors-ea4aaa?style=for-the-badge&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/ygorxwzs-ui)
[![GitHub stars](https://img.shields.io/github/stars/ygorxwzs-ui/shipcheck?style=for-the-badge&color=f59e0b)](https://github.com/ygorxwzs-ui/shipcheck/stargazers)

<sub>☕ Voluntary support — never required, always appreciated.<br>
📊 <a href="https://github.com/ygorxwzs-ui?tab=overview#js-contribution-activity-description">My contribution activity</a> · 🌐 <a href="https://ygorfolio.vercel.app">Portfolio</a> · 💼 <a href="https://www.linkedin.com/in/ygorbarbosadev/">LinkedIn</a></sub>

</div>
