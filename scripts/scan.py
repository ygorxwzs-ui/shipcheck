#!/usr/bin/env python3
"""Scanner estático de launch-blockers em apps gerados por IA/vibe coding (stdlib apenas).

Aponta sinais (não vereditos) mapeados às categorias do checklist:
segredos, banco exposto, authz/injeção, webhook, abuso/custo, deploy/env, deps.
Rode antes da revisão de runtime:

    python scripts/scan.py <repo-ou-pasta> [...]   # --json para automação; --strict sai 1 se achar algo
"""
import argparse
import json
import re
import sys
from pathlib import Path

SKIP_DIRS = {"node_modules", ".git", "dist", "build", "target", ".venv", "venv", "__pycache__", ".next"}
CODE_EXTS = {".ts", ".tsx", ".js", ".jsx", ".py", ".java", ".php", ".rb", ".go", ".cs", ".vue", ".svelte", ".html"}
CLIENT_HINT = ("client", "public", "browser", "frontend", "front-end", "components", "pages", "app")

# (categoria, regra, severidade, regex, mensagem)
RULES = [
    ("segredo", "stripe-live-key", "crit", re.compile(r"sk_live_[0-9a-zA-Z]{8,}"),
     "Chave Stripe live no código: troque por test key no dev e rotacione esta."),
    ("segredo", "aws-key", "crit", re.compile(r"AKIA[0-9A-Z]{16}"),
     "Access key AWS hardcoded: mova p/ env do servidor e rotacione."),
    ("segredo", "github-token", "crit", re.compile(r"(ghp_[0-9a-zA-Z]{20,}|github_pat_[0-9a-zA-Z_]{20,})"),
     "Token GitHub no código: revogue e regenere; use env/secret manager."),
    ("segredo", "private-key", "crit", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
     "Chave privada no repo: rotacione; nunca commite material criptográfico."),
    ("segredo", "service-role-client", "crit", re.compile(r"service[_-]?role", re.I),
     "Menção a service_role: se estiver em código de browser, é bypass do RLS — verifique o arquivo."),
    ("segredo", "jwt-in-code", "warn", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\."),
     "JWT hardcoded: se for chave real, rotacione; se for anon key pública, confirme que o RLS fecha o banco."),
    ("http", "hardcoded-localhost", "warn", re.compile(r"https?://(localhost|127\.0\.0\.1)(:\d+)?"),
     "URL localhost hardcoded: quebra em produção — use variável de ambiente."),
    ("injeção", "sql-concat", "warn", re.compile(r"(SELECT|INSERT|UPDATE|DELETE)\b[^;\"']*(\+|`)|\.query\(\s*`[^`]*\$\{"),
     "SQL montada por concatenação/template: use query parametrizada."),
    ("injeção", "dangerous-html", "warn", re.compile(r"dangerouslySetInnerHTML|document\.write\s*\(|innerHTML\s*="),
     "HTML cru a partir de dado: encoding de saída ou sanitização obrigatórios."),
    ("injeção", "shell-exec-input", "warn", re.compile(r"\bexec\s*\(\s*`|\bexec\s*\([^,)]*\+|child_process.*exec[^(]*\([^)]*\$\{"),
     "Comando de shell com interpolação: use spawn com args separados, nunca string com input."),
    ("webhook", "webhook-no-signature", "warn", re.compile(r"webhook", re.I),
     "Arquivo de webhook: confira se verifica assinatura sobre o body bruto e é idempotente (ver checklist #5)."),
    ("cors", "wildcard-cors", "warn", re.compile(r"Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]?\*"),
     "CORS wildcard: nunca com credenciais; use allowlist de origens."),
    ("debug", "debug-route", "warn", re.compile(r"['\"`]/debug|['\"`]debug['\"`]\s*:\s*true|DEBUG\s*=\s*true"),
     "Superfície de debug presente: garanta que está desligada em produção."),
]

ENV_REF = re.compile(r"(?:process\.env\.|import\.meta\.env\.|os\.environ(?:\.get)?\(|getenv\()\s*\[?\s*['\"]?([A-Z][A-Z0-9_]{2,})")
PUBLIC_SECRET_NAME = re.compile(r"(NEXT_PUBLIC_|VITE_|PUBLIC_)[A-Z0-9_]*(SECRET|PRIVATE|SERVICE_ROLE|PASSWORD)", re.I)


def iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for p in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS or part.startswith(".venv") for part in p.parts):
            continue
        if p.is_file():
            yield p


def scan(root: Path):
    findings, env_refs, has_lockfile, has_env_example = [], {}, False, False
    files = list(iter_files(root))
    names = {f.name for f in files}
    has_lockfile = bool(names & {"package-lock.json", "yarn.lock", "pnpm-lock.yaml",
                                  "poetry.lock", "uv.lock", "Gemfile.lock", "Cargo.lock"})
    has_env_example = any(n.startswith(".env.") and "example" in n or n == ".env.example" for n in names)

    for f in files:
        rel = str(f)
        low = rel.lower().replace("\\", "/")
        if f.name.startswith(".env") and "example" not in f.name:
            findings.append({"file": rel, "line": 0, "category": "segredo", "rule": "env-committed",
                             "severity": "crit",
                             "message": "Arquivo .env no repo: tire do git, rode o que estiver nele e garanta .env no .gitignore."})
        if f.suffix.lower() not in CODE_EXTS:
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        is_client = any(h in low for h in CLIENT_HINT)
        for i, line in enumerate(text.splitlines(), 1):
            for cat, rule, sev, rx, msg in RULES:
                if rule == "webhook-no-signature":
                    continue  # tratada por arquivo, abaixo
                if rx.search(line):
                    s = sev
                    if rule in ("service-role-client",) and not is_client:
                        s = "info"
                    findings.append({"file": rel, "line": i, "category": cat, "rule": rule,
                                     "severity": s, "message": msg})
            for m in ENV_REF.finditer(line):
                env_refs.setdefault(m.group(1), f"{rel}:{i}")
            if PUBLIC_SECRET_NAME.search(line):
                findings.append({"file": rel, "line": i, "category": "segredo", "rule": "public-secret-env",
                                 "severity": "crit",
                                 "message": "Variável pública (NEXT_PUBLIC_/VITE_) com nome de segredo: vai pro bundle do browser. Renomeie, mova p/ servidor e rotacione."})

        # webhook sem verificação de assinatura (por arquivo)
        if "webhook" in low or "webhook" in text.lower():
            if not re.search(r"constructEvent|verify|signature|hmac|timingSafeEqual", text, re.I):
                findings.append({"file": rel, "line": 0, "category": "webhook", "rule": "webhook-no-signature",
                                 "severity": "warn",
                                 "message": "Handler de webhook sem verificação de assinatura visível no arquivo — forjar um POST não pode liberar acesso (checklist #5)."})

    if env_refs and not has_env_example:
        findings.append({"file": str(root), "line": 0, "category": "deploy", "rule": "env-example-missing",
                         "severity": "warn",
                         "message": f"O código lê {len(env_refs)} env vars e não há .env.example: {', '.join(sorted(env_refs)[:8])}…"})
    if (names & {"package.json", "pyproject.toml", "requirements.txt", "pom.xml", "Gemfile", "go.mod"}) and not has_lockfile:
        findings.append({"file": str(root), "line": 0, "category": "deps", "rule": "lockfile-missing",
                         "severity": "warn",
                         "message": "Manifesto de dependências sem lockfile: build não reproduzível (fresh-clone pode divergir)."})
    return findings


def main(argv=None):
    ap = argparse.ArgumentParser(description="ShipCheck: sinais de launch-blockers (não-vereditos).")
    ap.add_argument("targets", nargs="+")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--strict", action="store_true", help="Exit 1 se houver achado crit/warn")
    a = ap.parse_args(argv)

    findings = []
    for t in a.targets:
        findings += scan(Path(t))

    if a.json:
        print(json.dumps(findings, ensure_ascii=False, indent=2))
    else:
        for f in findings:
            print(f"{f['file']}:{f['line']} [{f['severity']}] ({f['category']}/{f['rule']}) {f['message']}")
        print(f"\n{len(findings)} sinal(is). Confirme cada um com o teste correspondente "
              f"em references/checklist.md antes de corrigir.")
    return 1 if (a.strict and findings) else 0


if __name__ == "__main__":
    sys.exit(main())
