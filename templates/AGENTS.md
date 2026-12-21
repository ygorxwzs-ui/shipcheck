# Regras de segurança para este projeto (copie para a raiz do seu app)

Estas regras valem enquanto você (IA/agente) escreve código neste projeto.
O objetivo é não criar os furos que o ShipCheck depois precisa caçar.

## Segredos e config
- Nenhum segredo (chave de API, `service_role`, conexão com senha) em código de browser, commit ou bundle. Segredo só em env do servidor — e qualquer segredo que já vazou para o git é considerado comprometido: rotacione.
- Variável pública (`NEXT_PUBLIC_*`, `VITE_*`) nunca carrega segredo; chave publicável só é segura com regras de banco fechadas atrás dela.
- Mantenha `.env.example` completo (todos os nomes, nenhum valor real) e valide envs obrigatórias no startup: faltou → erro alto e imediato.
- Nunca hardcode `localhost`; toda URL/host vem de variável.

## Banco e autorização
- Row Level Security / rules ligadas em **toda** tabela exposta; padrão é negar, policy por operação.
- Todo endpoint que lê ou escreve um registro verifica no servidor se o chamador é dono daquele registro (nunca confie no ID vindo do browser nem em campo `role`/`plan` recebido).
- Escond­er botão não é permissão. Admin se checa no servidor, sempre.

## Entrada e pagamento
- Toda entrada passa por validação/schema no servidor; SQL sempre parametrizada; saída escapada por padrão.
- Webhook só age depois de verificar a assinatura sobre o body bruto; handler idempotente por event id; acesso liberado pelo evento verificado, nunca pela página de sucesso.
- Uploads: validar tipo/tamanho, armazenar privado, servir por URL assinada curta.

## Abuso e custo
- Login, cadastro, reset de senha e qualquer endpoint que chama API paga (LLM, e-mail, SMS) têm rate limit por IP+usuário e teto de gasto.
- Erros ao cliente são genéricos; detalhe (stack, query) só no log do servidor, sem segredos/PII.
- CORS é allowlist explícita; nunca `*` com credenciais.

## Antes de dizer “pronto”
- Rode o app de um clone limpo (instalar do lockfile, build, boot) e os testes.
- Pergunte antes de commitar: “isso funciona **proibindo** o que é proibido, ou só funciona no caminho feliz?”
