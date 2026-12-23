# Runtime probes seguros (só com autorização e contas de teste)

Receitas mínimas para as checagens que **não** dá pra fazer só lendo código.
Pré-condição sempre: app seu (ou autorização escrita), contas de teste criadas
pelo dono, e **pare ao provar** — nunca baixe/leia dado de usuário real.

## 1. Banco como anon (Supabase/PostgREST)

Com a chave **pública** que está no frontend (anon/publishable), sem token de usuário:

```bash
curl -s "$SUPABASE_URL/rest/v1/pacientes?select=*" \
  -H "apikey: $ANON_KEY" -H "Authorization: Bearer $ANON_KEY"
```

- Esperado (fechado): `401/403` ou lista vazia filtrada pela policy.
- Falha: `200` com linhas de terceiros → bloqueador. Pare na linha da sua conta de teste.

Para Firebase: tente ler o documento de teste **sem autenticação** com as rules atuais
(SDK com app anônimo ou REST `https://firestore.googleapis.com/...` sem bearer).

## 2. IDOR com duas contas (A e B)

```bash
# como A: pegue o ID de um registro de teste seu
curl -s http://localhost:8080/api/pacientes -H "Authorization: Bearer $TOKEN_A"
# como B: peça o MESMO id
curl -s http://localhost:8080/api/pacientes/<ID_DA_A> -H "Authorization: Bearer $TOKEN_B"
```

- Esperado (fechado): `403` ou `404`.
- Falha: `200` com o registro da A → bloqueador. Repita em escrita (PATCH/DELETE) e em rotas `/admin`.

## 3. Escalação por campo confiado

Envie, como usuário comum, um payload de cadastro/update contendo
`{"role":"admin"}` ou `{"plan":"premium","isPaid":true}`.
Falha: a resposta (ou o perfil relido) reflete o privilégio concedido.

## 4. Webhook forjado

Este POST pode alterar o estado do aplicativo. Execute somente em ambiente isolado de teste,
com contas e credenciais de pagamento de teste e autorização explícita.

```bash
curl -s -X POST http://localhost:8080/api/webhooks/stripe \
  -H "Content-Type: application/json" \
  -d '{"type":"checkout.session.completed","data":{"object":{"customer":"teste","metadata":{"userId":"<id-da-conta-B>"}}}}'
```

- Esperado (fechado): rejeitado por assinatura (400/401), nenhuma mudança de estado.
- Falha: B virou premium → bloqueador. (Em staging/local com secret de teste.)

## 5. Custo/abuso

20–50 chamadas seguidas num endpoint de login ou de LLM com a conta de teste:
esperado 429/limite; falha = todas 200. Não rode em produção com API paga real —
use test mode/chave com teto baixo.

## 6. Fresh-clone

```bash
git clone <repo> /tmp/teste-fresco && cd /tmp/teste-fresco
# instalar do lockfile, copiar SOMENTE as envs de produção (sem segredos reais), build + boot
```

Se quebrar aqui, quebrou para todo usuário novo/onboarding — bloqueador de lançamento, mesmo com 100% dos testes verdes no repo original.
