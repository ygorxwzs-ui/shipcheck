# ShipCheck checklist — o que falha, como testar, como corrigir

Ordem pela frequência com que aparece em auditorias públicas de apps gerados por IA
(banco exposto e segredos lideram; depois authz, abuso/custo, pagamentos, dependências,
injeção, storage, headers/CORS). Severidade: **B** = bloqueador de lançamento, **M** = major, **m** = menor.

## 1. Banco exposto (RLS/rules abertas) — B
- **Teste:** como `anon` (só a chave pública do frontend), tente ler/escrever uma tabela privada; no Supabase, confira RLS ligada em toda tabela exposta e grants revogados.
- **Falha:** 200 com dados, ou 204 numa escrita que você não deveria poder fazer.
- **Correção:** RLS ligada, uma policy por operação (SELECT/INSERT/UPDATE/DELETE por papel), grants mínimos; views com `security_invoker`.

## 2. Segredos no cliente e no git — B
- **Teste:** `python scripts/scan.py <repo>` + busque no build publicado (`sk_live_`, `service_role`, `BEGIN PRIVATE KEY`, connection string com senha).
- **Falha:** qualquer segredo server-side em código de browser ou commitado (mesmo já apagado depois).
- **Correção:** mover pra server function/edge; **rotacionar** o segredo exposto; `.env` no `.gitignore` antes do próximo commit.

## 3. Autorização por objeto (IDOR/BOLA) — B
- **Teste:** duas contas de teste A/B. Abra um registro da A como A, copie o ID, peça como B (URL, body e GraphQL). Repita em escrita (PUT/PATCH/DELETE) e em rotas admin.
- **Falha:** B lê/edita o registro da A.
- **Correção:** toda query filtra pelo dono/tenant do chamador no servidor; nunca confiar em ID vindo do browser.

## 4. Escalação de privilégio e mass-assignment — B
- **Teste:** como usuário normal, envie `role=admin`, `plan=premium`, `isPaid=true` nos campos de cadastro/update.
- **Falha:** a conta vira admin/grátis vira pago.
- **Correção:** DTOs com campos permitidos explícitos (allowlist), nunca vincular o body inteiro à entidade.

## 5. Pagamentos e webhooks sem verificação — B
- **Teste:** POST forjado no endpoint de webhook sem assinatura (`{"type":"checkout.session.completed"}`) — nada pode mudar.
- **Falha:** acesso liberado, pedido marcado pago.
- **Correção:** verificar assinatura sobre o **body bruto** com o segredo do provider (ex.: Stripe `constructEvent`), handlers idempotentes por event id, liberar acesso só pelo evento verificado — nunca pelo redirect de sucesso.

## 6. Autenticação quebrada — B
- **Teste:** JWT com assinatura removida/adulterada; token expirado; cookie sem `HttpOnly/Secure`; reset de senha sem expiração/uso único.
- **Falha:** requisição forjada aceita, sessão eterna.
- **Correção:** usar o provedor de auth sem “confiar no payload”, verificar assinatura sempre, expiração curta, cookies flags corretas.

## 7. Rate limit e custo aberto — B (se custa dinheiro) / M
- **Teste:** pergunte, por endpoint: “e se chamarem 10.000 vezes?” — login, cadastro, reset, envio de e-mail/SMS e **toda chamada a LLM paga**.
- **Falha:** resposta ilimitada (brute-force e denial-of-wallet).
- **Correção:** limiter por IP+usuário (edge/Upstash/Cloudflare ou middleware), teto de gasto por usuário, fila assíncrona nos webhooks.

## 8. Injeção e entrada sem validação — B
- **Teste:** busque sinks no scanner: SQL montada por concatenação, `exec` com input, `dangerouslySetInnerHTML`/`innerHTML` com dado do usuário, path montado de parâmetro.
- **Falha:** payload com `' OR 1=1`, `<script>`, `../` chega ao sink.
- **Correção:** queries parametrizadas, encoding de saída, validação+schema no servidor (nunca só no front), allowlist de paths.

## 9. Storage público e upload livre — M/B
- **Teste:** adivinhe/obtenha a URL de um arquivo privado de outro usuário; suba arquivo executável/html.
- **Falha:** bucket público lista ou serve arquivo alheio; upload vira hospedagem.
- **Correção:** bucket privado + URL assinada curta, validação de tipo/tamanho, nomes aleatórios.

## 10. Variáveis de ambiente e deploy — B (quebra o lançamento)
- **Teste:** clone limpo → instalar do lockfile → build de produção → subir. Liste toda env que o código lê (`process.env.*`, `import.meta.env.*`, `os.environ`) e compare com `.env.example` e com o ambiente de produção.
- **Falha clássica:** funciona no preview/local e quebra live — variável só em Development, segredo com prefixo `NEXT_PUBLIC_`/`VITE_` (vai pro bundle), URL `localhost` hardcoded, porta errada, arquivo só existe na sua máquina (case-sensitive no Linux).
- **Correção:** `.env.example` completo e sem segredos, validação de env obrigatória no startup (falhar alto), rebuild após mudar variável pública, pin de versão de runtime.

## 11. Dependências vulneráveis — M
- **Teste:** `npm audit` / `pip-audit` / `mvn dependency-check` (ou equivalente) a partir do lockfile.
- **Falha:** CVE alta/crítica em dependência de produção.
- **Correção:** atualizar o pacote vulnerável (com teste), remover dependência morta.

## 12. Debug e vazamento de erro — M
- **Teste:** abra `/debug`, `/admin`, `/actuator`, stack traces em respostas, source maps no bundle público.
- **Correção:** rotas de debug fora de produção; erro ao cliente genérico, detalhe só no log do servidor (sem segredos/PII no log).

## 13. CORS e headers — m/M
- **Teste:** resposta com `Access-Control-Allow-Origin: *` **com** credenciais; ausência de `X-Content-Type-Options`/CSP onde aplicável.
- **Correção:** allowlist de origens explícitas; headers mínimos via plataforma/framework.

## 14. Fresh-clone e documentação de setup — B (bloqueia qualquer outro usuário)
- **Teste:** uma pessoa (ou o agente) clona do zero seguindo só o README: instalou, subiu, usou o fluxo principal?
- **Falha:** comando errado, passo faltando, pré-requisito não declarado.
- **Correção:** README com o caminho feliz exato e testado; script de seed/smoke quando houver banco.

## 15. Observabilidade mínima — m
- **Teste:** um erro proposital em staging aparece em log/monitor com contexto (sem vazar segredo)?
- **Correção:** logging estruturado de erros + alerta básico; sem isso você descobre o incidente pelo usuário.

## 16. SSRF e saída do servidor — B
- **Teste:** procure sinks onde o **servidor busca uma URL ditada pelo usuário** (importar por URL, webhook de saída, proxy, preview de link). Tente apontar para `http://169.254.169.254/latest/meta-data/` (metadata de nuvem) e para endereços privados da rede.
- **Falha:** o servidor responde com conteúdo interno/metadata, ou segue redirect para IP privado.
- **Correção:** allowlist de esquemas (`https` apenas), resolução DNS + bloqueio de faixas privadas/link-local **no momento da conexão**, timeouts curtos, sem seguir redirects para endereços bloqueados.

## 17. CSRF em autenticação por cookie — M/B
- **Teste:** com sessão por cookie válida, faça um POST state-changing de outra origem (formulário simples) ou sem nenhum header anti-CSRF. Se o cookie não tem `SameSite=Lax/Strict`, o risco sobe.
- **Falha:** ação executada sem token CSRF e sem checagem de `Origin`/`Sec-Fetch-Site`.
- **Correção:** token CSRF (padrão do framework) ou checagem de Origin/Referer em toda mutação cookie-auth; `SameSite` como defesa em profundidade, não como única barreira.

## 18. Hashing de senha — B
- **Teste:** procure como a senha é guardada: `hashlib.md5/sha1` aplicado a senha, comparação direta com literal, ou campo `password` em claro no banco.
- **Correção:** bcrypt/argon2id/scrypt (ou o provedor de auth do stack) com salt por usuário; comparação em tempo constante; nunca logar o valor.

## 19. Slopsquatting e cadeia de suprimento — M
- **Teste:** toda dependência declarada **existe de verdade** (nome conferido no registry, downloads/idade plausíveis, escopo correto) e está no lockfile; scripts `preinstall/postinstall` revisados — pacote alucinado pela IA é registrado pelo atacante em dias.
- **Correção:** gerar o lockfile com install real, remover dependência que não resolve, fixar versões, revisar scripts de install antes de confiar.

## 20. Inventário de rotas fail-closed — B
- **Teste:** liste **todas** as rotas/endpoints (incluindo webhooks, exports e debug) e classifique cada uma: pública / autenticada (qual papel) / admin. Rota não classificada = achado; rota pública que lê dado = bloqueador até prova contrária.
- **Correção:** deny-by-default no framework (middleware de auth global com allowlist pública explícita); revisão da lista a cada release que adiciona rota.

## 21. Segredo no histórico do git — B
- **Teste:** `python scripts/scan.py <repo> --git-history` (ou gitleaks/trufflehog se disponíveis). Apagar o arquivo no commit seguinte **não** revoga o vazamento.
- **Correção:** rotacionar o segredo **primeiro**; depois, se necessário, reescrever histórico (com aviso a quem clonou) — nessa ordem.

## Fora de escopo deste checklist
Pentest profundo, análise de binário, conformidade regulatória (LGPD/PCI/HIPAA) e auditoria de modelo de IA — o ShipCheck é a triagem de pré-lançamento executável em minutos, não substitui auditoria profissional para domínios regulados.
