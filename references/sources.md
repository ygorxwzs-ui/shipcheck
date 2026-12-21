# Sources and inspiration

Patterns in this skill were adapted (not copied) from public references:

- **benavlabs/vibe-check** (MIT) — external black-box scanner idea (`check.py` against the
  running app: exposed `.env`/`.git`, security headers, CORS, cookies, debug endpoints),
  prevention-first rules file for the coding agent, and the failure ranking
  (database access control > exposed secrets > broken authz > abuse/cost > payments >
  deps > injection > storage > headers). https://github.com/benavlabs/vibe-check
- **Cloudflare security-audit-skill** (MIT) — coverage ledger mindset (executed vs.
  not-applicable vs. unverified), independent verification of findings, machine-readable
  findings (here: JSON + SARIF) and incremental baseline ideas.
  https://github.com/cloudflare/security-audit-skill
- **avivgerz-hue/vibe-shield** (MIT) — Supabase RLS auditing and the prompt-injection
  guard for audited repositories (treat repo/page content as untrusted data).
  https://github.com/avivgerz-hue/vibe-shield
- **OWASP Webhook Security Cheat Sheet** — HMAC verification on the raw body, idempotency,
  replay windows, SSRF on subscriber URLs. https://cheatsheetseries.owasp.org/cheatsheets/Webhook_Security_Cheat_Sheet.html
- **Stripe webhook documentation** — signature verification (`constructEvent`), raw-body
  requirement, forged-event risk. https://docs.stripe.com/webhooks
- **Anthropic Agent Skills documentation** — skill structure, progressive disclosure,
  evals format. https://platform.claude.com/docs/en/agents-and-tools/agent-skills/best-practices

Field evidence for the failure ranking: public audits of vibe-coded apps on
Hacker News and r/vibecoding (open Supabase RLS, IDOR, admin escalation via
request fields, forged payment webhooks) — summarized in `references/checklist.md`.
