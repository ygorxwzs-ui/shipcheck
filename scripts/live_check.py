#!/usr/bin/env python3
"""Sondas externas read-only num app publicado (ShipCheck).

Uso exige --confirm-ownership. Só GET/HEAD/OPTIONS em caminhos públicos conhecidos;
nada de credenciais, nada de escrita. Inspirado no scanner externo do vibe-check
(benavlabs/vibe-check): headers, .env/.git expostos, debug endpoints, CORS e cookies.

    python scripts/live_check.py https://seu-app.com --confirm-ownership [--json] [--strict]
"""
import argparse
import json
import re
import sys
import urllib.error
import urllib.request

PROBE_PATHS = ["/.env", "/.git/config", "/debug", "/actuator/health", "/swagger-ui.html", "/api/docs"]  # shipcheck:allow (paths sondados)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def classify_headers(headers: dict, is_https: bool):
    """headers: dict com chaves minúsculas. Retorna lista de achados (string)."""
    out = []
    if "content-security-policy" not in headers:
        out.append("Sem Content-Security-Policy — XSS de injeção tem caminho livre (adicionar CSP).")
    if is_https and "strict-transport-security" not in headers:
        out.append("Sem HSTS em HTTPS — downgrade/MITM facilitado.")
    if "x-content-type-options" not in headers:
        out.append("Sem X-Content-Type-Options: nosniff — MIME sniffing habilitado.")
    if "referrer-policy" not in headers:
        out.append("Sem Referrer-Policy — vazamento de URLs sensíveis para terceiros.")
    return out


def classify_cookies(set_cookies, is_https: bool):
    out = []
    for c in set_cookies:
        attributes = {part.strip().split("=", 1)[0].lower() for part in c.split(";")[1:]}
        name = c.split("=", 1)[0].strip() or "cookie"
        if is_https and "secure" not in attributes:
            out.append(f"Cookie '{name}' sem Secure em HTTPS.")
        if "httponly" not in attributes:
            out.append(f"Cookie '{name}' sem HttpOnly (token legível por JS).")
        if "samesite" not in attributes:
            out.append(f"Cookie '{name}' sem SameSite.")
    return out


def classify_exposure(path: str, status: int, body: str):
    if 300 <= status < 400:
        return ("info", "coverage", "redirect-unverified",
                f"Redirecionamento em {path}: destino não verificado; autorize-o separadamente.")
    if status != 200:
        return None
    if path == "/.env" and re.search(r"(?m)^[A-Z][A-Z0-9_]*=", body):
        return ("crit", "segredo", "env-exposed", ".env servido publicamente: rotacione TODOS os segredos nele.")
    if path == "/.git/config" and "[core]" in body:
        return ("crit", "segredo", "git-exposed", ".git/config público: o repo inteiro está downloading — remova do deploy.")
    if path in ("/debug", "/swagger-ui.html", "/api/docs"):  # shipcheck:allow
        return ("warn", "debug", "debug-endpoint-publico", f"Endpoint de debug/docs público ({path}): desligue ou proteja em produção.")
    if path == "/actuator/health":
        return ("info", "debug", "actuator-health", "/actuator/health público: aceitável se só 'UP'; esconda detalhes.")
    return None


def _get(url, headers=None, method="GET"):
    req = urllib.request.Request(url, method=method,
                                 headers={"User-Agent": "ShipCheck/1.0 (+auditoria autorizada)", **(headers or {})})
    try:
        with urllib.request.build_opener(_NoRedirect()).open(req, timeout=12) as r:
            return r.status, dict((k.lower(), v) for k, v in r.headers.items()), r.headers.get_all("Set-Cookie") or [], r.read(8000).decode("utf-8", "ignore")
    except urllib.error.HTTPError as e:
        with e:
            return e.code, dict((k.lower(), v) for k, v in e.headers.items()), e.headers.get_all("Set-Cookie") or [], ""
    except urllib.error.URLError as e:
        print(f"ERRO DE REDE em {url}: {e.reason}", file=sys.stderr)
        raise SystemExit(3)


def main(argv=None):
    ap = argparse.ArgumentParser(description="ShipCheck live: headers, exposição e CORS do app publicado.")
    ap.add_argument("url")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--strict", action="store_true", help="Exit 1 se houver crit/warn")
    ap.add_argument("--confirm-ownership", action="store_true",
                    help="Obrigatório: declara que o app é seu ou você tem autorização escrita para testar")
    a = ap.parse_args(argv)
    if not a.confirm_ownership:
        ap.error("recusado: passe --confirm-ownership apenas para apps seus/autorizados")

    base = a.url.rstrip("/")
    is_https = base.startswith("https://")
    findings = []

    status, headers, cookies, body = _get(base + "/")
    if 300 <= status < 400:
        print("shipcheck: URL redirecionou; destino não verificado, informe a URL final autorizada", file=sys.stderr)
        return 2
    for msg in classify_headers(headers, is_https):
        findings.append({"severity": "warn", "category": "headers", "rule": "missing-header", "message": msg})
    for msg in classify_cookies(cookies, is_https):
        findings.append({"severity": "warn", "category": "cookies", "rule": "cookie-flags", "message": msg})

    acao = headers.get("access-control-allow-origin", "")
    if acao == "*":
        findings.append({"severity": "warn", "category": "cors", "rule": "wildcard-cors-live",
                         "message": "Access-Control-Allow-Origin: * no app publicado — use allowlist."})  # shipcheck:allow

    if re.search(r"sourceMappingURL=(\S+)", body):  # shipcheck:allow
        findings.append({"severity": "warn", "category": "deps", "rule": "sourcemap-shipped",
                         "message": "Homepage referencia source map: o código-fonte original está público."})

    for path in PROBE_PATHS:
        try:
            st, _h, _c, b = _get(base + path)
        except SystemExit:
            continue
        hit = classify_exposure(path, st, b)
        if hit:
            sev, cat, rule, msg = hit
            findings.append({"severity": sev, "category": cat, "rule": rule, "message": f"{msg} ({path})"})

    if a.json:
        print(json.dumps(findings, ensure_ascii=False, indent=2))
    else:
        for f in findings:
            print(f"[{f['severity']}] ({f['category']}/{f['rule']}) {f['message']}")
        print(f"\n{len(findings)} sinal(is) ao vivo. Confirme com o contexto (templates/CDN mudam headers) "
              f"antes de corrigir; runtime de authz/DB continua em scripts/probes.py.")
    return 1 if (a.strict and findings) else 0


if __name__ == "__main__":
    sys.exit(main())
