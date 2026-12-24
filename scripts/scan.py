#!/usr/bin/env python3
"""Scanner estático de launch-blockers em apps gerados por IA/vibe coding (stdlib apenas).

Aponta sinais (não vereditos) mapeados às categorias do checklist do ShipCheck.
Rode antes das checagens de runtime:

    python scripts/scan.py discovery <repo-ou-pasta> [...]   # --json p/ automação
    python scripts/scan.py --strict <alvo>                  # exit 1 se houver achado

Pastas de teste/fixtures do próprio repo-alvo (tests/, examples/) são puladas por
padrão para não gerar falso-positivo com segredos de exemplo; use --include-fixtures
para incluí-las (útil ao auditar o app de exemplo deste repo).
"""
import argparse
import json
import re
import stat
import sys
from pathlib import Path
from urllib.parse import quote

SKIP_DIRS = {"node_modules", ".git", "dist", "build", "target", "__pycache__", ".next"}
CODE_EXTS = {".ts", ".tsx", ".js", ".jsx", ".py", ".java", ".php", ".rb", ".go", ".cs", ".vue", ".svelte", ".html"}
CLIENT_HINT = ("client", "public", "browser", "frontend", "front-end", "components", "pages")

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
    ("segredo", "service-role-client", "crit", re.compile(r"service[_-]?role", re.I),  # shipcheck:allow (regex/literal de detecção)
     "Menção a service_role: se estiver em código de browser, é bypass do RLS — verifique o arquivo."),  # shipcheck:allow (regex/literal de detecção)
    ("segredo", "jwt-in-code", "warn", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\."),
     "JWT hardcoded: se for chave real, rotacione; se for anon key pública, confirme que o RLS fecha o banco."),
    ("segredo", "hardcoded-password", "crit", re.compile(r"(?i)(password|senha)\s*[:=]\s*['\"][^'\"]{8,}['\"]"),
     "Senha literal no código: mova p/ env/secret manager e rotacione se já foi commitada."),
    ("http", "hardcoded-localhost", "warn", re.compile(r"https?://(localhost|127\.0\.0\.1)(:\d+)?"),
     "URL localhost hardcoded: quebra em produção — use variável de ambiente."),
    ("injeção", "sql-concat", "warn", re.compile(r"(SELECT|INSERT|UPDATE|DELETE)\b[^;\"']*(\+|`)|\.query\(\s*`[^`]*\$\{"),
     "SQL montada por concatenação/template: use query parametrizada."),
    ("injeção", "dangerous-html", "warn", re.compile(r"dangerouslySetInnerHTML|document\.write\s*\(|innerHTML\s*="),  # shipcheck:allow (regex/literal de detecção)
     "HTML cru a partir de dado: encoding de saída ou sanitização obrigatórios."),
    ("injeção", "shell-exec-input", "warn", re.compile(r"\bexec\s*\(\s*`|\bexec\s*\([^,)]*\+|child_process.*exec[^(]*\([^)]*\$\{"),
     "Comando de shell com interpolação: use spawn com args separados, nunca string com input."),
    ("cors", "wildcard-cors", "warn", re.compile(r"Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]?\*|origin\s*:\s*['\"]\*['\"]|(?<![\w.])cors\(\s*\)"),
     "CORS wildcard: nunca com credenciais; use allowlist de origens."),
    ("cors", "cors-reflect-origin", "warn", re.compile(r"origin\s*:\s*true\b"),  # shipcheck:allow (regex/literal de detecção)
     "CORS reflete qualquer origem (origin:true): com credenciais, vire allowlist."),  # shipcheck:allow
    ("injeção", "code-exec", "crit", re.compile(r"\beval\s*\(|new\s+Function\s*\(|pickle\.loads?|yaml\.load\s*\((?!.*Loader\s*=\s*SafeLoader)"),
     "Execução de código/desserialização insegura sobre dado: eval/Function/pickle/yaml.load sem SafeLoader."),
    ("debug", "framework-debug", "warn", re.compile(r"debug\s*=\s*True|DEBUG\s*=\s*true|devtools\s*:\s*true", re.I),
     "Modo debug de framework ligado (reloader/stack interativa): desligue em produção."),
    ("ssrf", "ssrf-sink", "warn", re.compile(r"(requests|httpx|axios)\.get\(\s*f['\"]|fetch\(\s*`[^`]*\$\{|axios\.get\(\s*`[^`]*\$\{"),
     "Servidor buscando URL montada de input: exija allowlist + bloqueio de IP privado/metadata (checklist #16)."),
    ("auth", "weak-password-hash", "crit", re.compile(r"hashlib\.(md5|sha1)\s*\(|createHash\(\s*['\"](md5|sha1)['\"]|MessageDigest\.getInstance\(\s*['\"](MD5|SHA-1)['\"]"),
     "Hash fraco (MD5/SHA1) possivelmente sobre senha: use bcrypt/argon2/scrypt com salt."),
    ("auth", "password-plain-compare", "warn", re.compile(r"(?i)password\s*(==|===|\.equals\()\s*['\"]"),
     "Comparação de senha com literal/comparação direta: hash com salt + compare constante."),
    ("debug", "debug-route", "warn", re.compile(r"['\"`]/debug|['\"`]debug['\"`]\s*:\s*true|DEBUG\s*=\s*true"),
     "Superfície de debug presente: garanta que está desligada em produção."),
    ("debug", "tls-verification-off", "crit", re.compile(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|CERT_NONE"),  # shipcheck:allow (regex/literal de detecção)
     "Verificação TLS desligada: reativa a validação ou o canal vira MITM."),
    ("deps", "sourcemap-shipped", "info", re.compile(r"sourceMappingURL="),  # shipcheck:allow (regex/literal de detecção)
     "Source map referenciado no artefato público: mapa expõe o código-fonte original."),
]

ENV_REF = re.compile(r"(?:process\.env\.|import\.meta\.env\.|os\.environ(?:\.get)?\(|getenv\()\s*\[?\s*['\"]?([A-Z][A-Z0-9_]{2,})")
PUBLIC_SECRET_NAME = re.compile(r"(NEXT_PUBLIC_|VITE_|PUBLIC_)[A-Z0-9_]*(SECRET|PRIVATE|SERVICE_ROLE|PASSWORD)", re.I)  # shipcheck:allow (regex/literal de detecção)


def iter_files(root: Path, include_fixtures: bool):
    if _is_link(root.lstat()):
        raise OSError(f"target is a link; select the resolved path explicitly: {root}")
    if root.is_file():
        yield root
        return
    boundary = root.resolve(strict=True)
    pending = [root]
    while pending:
        directory = pending.pop()
        for p in sorted(directory.iterdir()):
            if p.name in SKIP_DIRS or p.name.startswith(".venv"):
                continue
            if directory == root and not include_fixtures and p.name in ("tests", "examples", "test", "__tests__"):
                continue
            entry = p.lstat()
            if _is_link(entry):
                try:
                    target = p.resolve(strict=True)
                except RuntimeError as exc:
                    raise OSError(f"cyclic link: {p}") from exc
                if not target.is_relative_to(boundary):
                    raise OSError(f"link outside scan root: {p}")
                if target.is_file():
                    yield p
            elif stat.S_ISDIR(entry.st_mode):
                pending.append(p)
            elif stat.S_ISREG(entry.st_mode):
                yield p


def _is_link(entry):
    return stat.S_ISLNK(entry.st_mode) or (
        getattr(entry, "st_reparse_tag", None) == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1)
    )


def _dependency_names(manifest):
    if not isinstance(manifest, dict):
        raise ValueError("manifesto inválido")
    names = set()
    for field in ("dependencies", "devDependencies"):
        group = manifest.get(field, {})
        if not isinstance(group, dict):
            raise ValueError(f"{field} inválido")
        names.update(group)
    return names


def _locked_names(lock, content, manifest, declared):
    if lock.name != "package-lock.json":
        if lock.parent != manifest.parent or not content.strip():
            raise ValueError("lockfile compartilhado ou vazio")
        # Yarn and pnpm: name presence only, not version or importer resolution.
        return {dep for dep in declared if re.search(
            r"(?<![\w.@/-])" + re.escape(dep) + r"(?![\w./-])", content)}
    if not isinstance(content, dict):
        raise ValueError("package-lock inválido")
    packages = content.get("packages")
    if isinstance(packages, dict):
        key = manifest.parent.relative_to(lock.parent).as_posix() if manifest.parent != lock.parent else ""
        if key in packages:
            return _dependency_names(packages[key])
        if not key:
            return {dep for dep in declared if f"node_modules/{dep}" in packages}
    elif "packages" not in content and lock.parent == manifest.parent and isinstance(content.get("dependencies"), dict):
        return set(content["dependencies"])
    raise ValueError("formato ou workspace não identificado")


def _js_findings(files):
    locks = {}
    cache = {}
    for path in files:
        if path.name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"):
            locks.setdefault(path.parent, []).append(path)
    for path in files:
        if path.name != "package.json":
            continue
        base = {"file": str(path), "line": 0, "category": "deps", "severity": "warn"}
        try:
            manifest = json.loads(path.read_text(encoding="utf-8"))
            declared = _dependency_names(manifest)
            scripts = manifest.get("scripts", {})
            if not isinstance(scripts, dict):
                raise ValueError("scripts inválidos")
            risky = [k for k in ("preinstall", "postinstall") if k in scripts]
            if risky:
                yield {**base, "rule": "install-scripts", "severity": "info",
                       "message": f"Scripts de install ({', '.join(risky)}): revise antes de executar."}
            candidates = next((locks[p] for p in path.parents if p in locks), [])
            if not candidates:
                yield {**base, "rule": "lockfile-missing", "message": "Nenhum lockfile JS encontrado para este manifesto."}
                continue
            if len(candidates) != 1:
                raise ValueError("múltiplos lockfiles na mesma pasta")
            lock = candidates[0]
            if lock not in cache:
                raw = lock.read_text(encoding="utf-8")
                cache[lock] = json.loads(raw) if lock.name == "package-lock.json" else raw
            locked = _locked_names(lock, cache[lock], path, declared)
        except ValueError as exc:
            yield {**base, "rule": "lockfile-unverified", "category": "coverage", "severity": "info",
                   "message": f"Comparação de dependências não verificada: {exc}."}
            continue
        for dep in sorted(declared - locked):
            yield {**base, "rule": "dep-not-in-lockfile",
                   "message": f"Dependência '{dep}' ausente do lockfile aplicável: confira o nome e atualize o lockfile."}


def scan(root: Path, include_fixtures: bool = False):
    findings, env_refs = [], {}
    files = list(iter_files(root, include_fixtures))
    names = {f.name for f in files}
    has_lockfile = bool(names & {"package-lock.json", "yarn.lock", "pnpm-lock.yaml",
                                  "poetry.lock", "uv.lock", "Gemfile.lock", "Cargo.lock"})
    env_example_name = next((n for n in names if n.startswith(".env") and "example" in n), None)

    for f in files:
        rel = str(f)
        low = rel.lower().replace("\\", "/")
        if f.name.startswith(".env") and "example" not in f.name and env_example_name != f.name:
            findings.append({"file": rel, "line": 0, "category": "segredo", "rule": "env-committed",
                             "severity": "crit",
                             "message": "Arquivo .env encontrado no alvo: confirme se está versionado ou exposto; se houver vazamento, rotacione os segredos."})
        if f.suffix.lower() not in CODE_EXTS:
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise OSError(f"could not read {f}: {exc}") from exc
        is_client = any(h in low for h in CLIENT_HINT)
        for i, line in enumerate(text.splitlines(), 1):
            if "shipcheck:allow" in line:  # supressão explícita por linha (documente o porquê no código)
                continue
            for cat, rule, sev, rx, msg in RULES:
                if rx.search(line):
                    s = sev
                    if rule == "service-role-client" and not is_client:  # shipcheck:allow
                        s = "info"
                    findings.append({"file": rel, "line": i, "category": cat, "rule": rule,
                                     "severity": s, "message": msg})
            for m in ENV_REF.finditer(line):
                env_refs.setdefault(m.group(1), f"{rel}:{i}")
            if PUBLIC_SECRET_NAME.search(line):  # shipcheck:allow
                findings.append({"file": rel, "line": i, "category": "segredo", "rule": "public-secret-env",
                                 "severity": "crit",
                                 "message": "Variável pública (NEXT_PUBLIC_/VITE_) com nome de segredo: vai pro bundle do browser. Renomeie, mova p/ servidor e rotacione."})  # shipcheck:allow (regex/literal de detecção)

        # CSRF: mutação com cookie no arquivo e nenhuma menção a token/origin check
        if re.search(r"\.(post|put|patch|delete)\s*\(", text, re.I) and "cookie" in text.lower() \
                and not re.search(r"csrf|xsrf|same-site|sameSite|sec-fetch-site", text, re.I):
            findings.append({"file": rel, "line": 0, "category": "auth", "rule": "csrf-missing-token",
                             "severity": "warn",
                             "message": "Mutação com auth por cookie e sem token CSRF visível no arquivo: confirme proteção (token/Origin) ou adicione (checklist #17)."})

        # handler de webhook = arquivo de webhook OU rota cujo corpo fala de webhook; menção solta em texto não conta
        path_hit = "webhook" in low
        route_hit = bool(re.search(r"(app|router)\.(post|route)|def\s+post|export\s+async\s+function\s+POST|@app\.route", text, re.I)) and "webhook" in text.lower()
        if path_hit or route_hit:
            if not re.search(r"constructEvent|verify|signature|hmac|timingSafeEqual", text, re.I):
                findings.append({"file": rel, "line": 0, "category": "webhook", "rule": "webhook-no-signature",
                                 "severity": "warn",
                                 "message": "Handler de webhook sem verificação de assinatura visível no arquivo — forjar um POST não pode liberar acesso (checklist #5)."})

    # envs referenciadas × .env.example
    if env_refs:
        if env_example_name:
            example_text = (next(f for f in files if f.name == env_example_name)
                            .read_text(encoding="utf-8", errors="replace"))
            declared = set(re.findall(r"(?m)^\s*([A-Z][A-Z0-9_]+)\s*=", example_text))
            missing = sorted(set(env_refs) - declared)
            if missing:
                findings.append({"file": str(root), "line": 0, "category": "deploy", "rule": "env-undocumented",
                                 "severity": "warn",
                                 "message": f"Envs usadas no código e fora do .env.example: {', '.join(missing)} — fresh-clone vai quebrar."})
        else:
            findings.append({"file": str(root), "line": 0, "category": "deploy", "rule": "env-example-missing",
                             "severity": "warn",
                             "message": f"O código lê {len(env_refs)} env vars e não há .env.example: {', '.join(sorted(env_refs)[:8])}…"})
    if names & {"pyproject.toml", "requirements.txt", "pom.xml", "Gemfile", "go.mod"} and not has_lockfile:
        findings.append({"file": str(root), "line": 0, "category": "deps", "rule": "lockfile-missing",
                         "severity": "warn",
                         "message": "Manifesto de dependências sem lockfile: build não reproduzível (fresh-clone pode divergir)."})

    findings.extend(_js_findings(files))
    findings.sort(key=lambda x: (x["file"], x["line"], x["rule"]))
    return findings


def scan_git_history(root: Path):
    """Segredos nos diffs do histórico (apagar o arquivo não apaga o vazamento)."""
    import subprocess
    directory = root.is_dir()
    try:
        out = subprocess.run(
            ["git", "--literal-pathspecs", "log", "--all", "-U0", "--no-color", "-p", "--max-count=300",
             "--", "." if directory else root.name],
            cwd=root if directory else root.parent, capture_output=True, text=True, timeout=60, errors="replace")
    except (OSError, subprocess.SubprocessError) as exc:
        raise OSError(f"git history scan failed: {exc}") from exc
    if out.returncode != 0:
        raise OSError("git history scan failed; verify the target is a Git repository with commits")
    findings, seen = [], set()
    credential_rules = {"stripe-live-key", "aws-key", "github-token", "private-key", "hardcoded-password"}
    secret_rules = [(r, rx) for _, r, _, rx, _ in RULES if r in credential_rules]
    for line in out.stdout.splitlines():
        if not line.startswith("+") or line.startswith("+++"):
            continue
        for rule, rx in secret_rules:
            if rx.search(line) and rule not in seen:
                seen.add(rule)
                findings.append({"file": "git-history", "line": 0, "category": "segredo", "rule": rule,
                                 "severity": "crit",
                                  "message": f"Padrão '{rule}' no histórico git: confirme se a credencial é real e, se for, rotacione-a."})
    return findings


def _sarif_root(target):
    directory = (target if target.is_dir() else target.parent).resolve()
    return next((p for p in (directory, *directory.parents) if (p / ".git").exists()), directory)


def to_sarif(findings, root=None):
    rules, seen = [], {}
    for f in findings:
        if f["rule"] not in seen:
            seen[f["rule"]] = len(rules)
            rules.append({"id": f["rule"], "name": f["rule"],
                          "shortDescription": {"text": f"{f['category']}/{f['rule']}"},
                          "fullDescription": {"text": f["message"]}})
    level = {"crit": "error", "warn": "warning", "info": "note"}
    results = []
    root = root or Path.cwd()
    for f in findings:
        result = {"ruleId": f["rule"], "level": level[f["severity"]], "message": {"text": f["message"]}}
        results.append(result)
        if f["file"] == "git-history":
            continue
        path = Path(f["file"]).resolve()
        if path == root or path.is_dir() or not path.is_relative_to(root):
            continue
        location = {"artifactLocation": {"uri": quote(path.relative_to(root).as_posix())}}
        if f["line"] > 0:
            location["region"] = {"startLine": f["line"]}
        result["locations"] = [{"physicalLocation": location}]
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "shipcheck-scan", "rules": rules}}, "results": results}]}


def main(argv=None):
    ap = argparse.ArgumentParser(description="ShipCheck: sinais de launch-blockers (não-vereditos).")
    ap.add_argument("targets", nargs="+")
    ap.add_argument("--json", action="store_true", help="Sai em JSON")
    ap.add_argument("--sarif", action="store_true", help="Sai em SARIF 2.1.0 (GitHub code scanning)")
    ap.add_argument("--strict", action="store_true", help="Exit 1 se houver achado")
    ap.add_argument("--fail-on", choices=["info", "warn", "crit", "none"], default=None,
                    help="Exit 1 se houver achado com severidade >= este nível (default: none)")
    ap.add_argument("--include-fixtures", action="store_true",
                    help="Inclui tests/ e examples/ do alvo (ex.: auditar examples/vulnerable-app)")
    ap.add_argument("--git-history", action="store_true",
                    help="Também varre os diffs do histórico git por segredos (requer git no PATH)")
    a = ap.parse_args(argv)

    for target in a.targets:
        if not Path(target).exists():
            ap.error(f"path does not exist: {target}")

    findings = []
    sarif_groups = {}
    for t in a.targets:
        start = len(findings)
        try:
            findings += scan(Path(t), include_fixtures=a.include_fixtures)
        except OSError as exc:
            print(f"shipcheck: scan failed: {exc}", file=sys.stderr)
            return 2
        if a.git_history:
            try:
                findings += scan_git_history(Path(t))
            except OSError as exc:
                print(f"shipcheck: {exc}", file=sys.stderr)
                return 2
            print("shipcheck: git history scan is limited to 300 commits available locally", file=sys.stderr)
        if a.sarif:
            sarif_groups.setdefault(_sarif_root(Path(t)), []).extend(findings[start:])

    if a.sarif:
        reports = [to_sarif(group, root) for root, group in sarif_groups.items()]
        report = reports[0]
        report["runs"] = [item["runs"][0] for item in reports]
        print(json.dumps(report, ensure_ascii=False, indent=2))
    elif a.json:
        print(json.dumps(findings, ensure_ascii=False, indent=2))
    else:
        for f in findings:
            print(f"{f['file']}:{f['line']} [{f['severity']}] ({f['category']}/{f['rule']}) {f['message']}")
        print(f"\n{len(findings)} sinal(is). Confirme cada um com o teste correspondente "
              f"em references/checklist.md antes de corrigir.")
    if a.fail_on and a.fail_on != "none":
        order = {"info": 1, "warn": 2, "crit": 3}
        threshold = order[a.fail_on]
        if any(order.get(f["severity"], 0) >= threshold for f in findings):
            return 1
    return 1 if (a.strict and findings) else 0


if __name__ == "__main__":
    sys.exit(main())
