# Report template — ship / no-ship

Copie a estrutura. Veredito na primeira linha, evidência por achado, nada de
check “passou” sem execução.

```markdown
# ShipCheck — <app>
**Veredito: NO-SHIP** (2 bloqueadores) · escopo: repo + URL pública · modo: somente leitura, contas de teste A/B
Data: <AAAA-MM-DD> · Scanner: scripts/scan.py

## Bloqueadores (corrigir antes de lançar)
| Sev | Check | Evidência (reprodução) | Menor correção |
|---|---|---|---|
| B | Banco exposto (RLS) | Como anon, GET em `pacientes` retornou 200 com a linha de teste | Ligar RLS + policy SELECT só do dono; revogar grants default |
| B | Segredo no frontend | `service_role` key em `src/lib/supabase.ts:14` (e no bundle) | Mover p/ server function; rotacionar a chave; redeploy |

## Majors
| Sev | Check | Evidência | Menor correção |
|---|---|---|---|
| M | Rate limit ausente | POST /api/ask sem teto: 50 chamadas seguidas, todas 200 | Limiter por usuário (ex.: 60/min) + cap de gasto |

## Verificado e OK
- Webhook Stripe: assinatura forjada rejeitada (401) — teste executado em <data>.
- Clone limpo: `npm ci && npm run build` passa; envs conferem com .env.example.

## Não verificado
- Carga/e2e em produção (sem conta de teste com dados reais — por desenho).
- Pentest externo e conformidade regulatória: fora de escopo desta triagem.

## Resumo compartilhável
🚢/🛑 <app>: NO-SHIP — 2 bloqueadores (banco aberto como anon; chave service_role no frontend).
0 dados de usuário real tocados (só contas de teste). Relatório completo no repo.
```

## Regras do relatório

- **Evidência > adjetivo:** cada achado cita o comando, a requisição ou a linha de código que o produziu.
- **Reprodução interrompida:** ao provar exposição, pare no registro de teste; nunca baixe a tabela inteira.
- **Severidade honesta:** bloqueador = perda de dados, dinheiro ou acesso indevido verificado. Cosmético não vira bloqueador pra inflar relatório.
- **Sem PASS inventado:** item não executado entra em “Não verificado”, nunca em “OK”.
