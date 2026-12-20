# Exemplo vulnerável (fixture de demonstração)

App **propositalmente furado** para testar o ShipCheck. Não execute em produção — nem rode com segredos reais.

O que o scanner deve encontrar (`python scripts/scan.py examples/vulnerable-app`):

| Sinal esperado | Arquivo |
| --- | --- |
| `env-committed` (crit) | `.env` |
| `stripe-live-key` (crit) | `src/client.ts` |
| `service-role-client` (crit em cliente) | `src/client.ts` |
| `hardcoded-localhost` (warn) | `src/client.ts` |
| `public-secret-env` (crit) | `src/client.ts` (`NEXT_PUBLIC_API_SECRET`) |
| `sql-concat` (warn) | `src/db.ts` |
| `webhook-no-signature` (warn) | `src/api/webhook.ts` |
| `hardcoded-password` (crit) | `src/config.ts` |
| `tls-verification-off` (crit) | `src/config.ts` |
| `env-undocumented` (warn) | `DATABASE_URL`/`API_BASE_URL` lidas e fora do `.env.example` |
| `lockfile-missing` (warn) | `package.json` sem lockfile |

Se algum item não aparecer, o scanner regrediu — os testes em `tests/` cobrem as regras equivalentes.
