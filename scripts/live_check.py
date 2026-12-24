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
from http.client import HTTPException

BODY_LIMIT = 8000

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
            data = r.read(BODY_LIMIT + 1)
            headers = {k.lower(): v for k, v in r.headers.items()}
            return (r.status, headers, r.headers.get_all("Set-Cookie") or [],
                    data[:BODY_LIMIT].decode("utf-8", "ignore"), len(data) > BODY_LIMIT)
    except urllib.error.HTTPError as e:
        with e:
            return e.code, {k.lower(): v for k, v in e.headers.items()}, e.headers.get_all("Set-Cookie") or [], "", False


def main(argv=None):
    ap = argparse.ArgumentParser(description="ShipCheck live: headers, exposição e CORS do app publicado.")
    ap.add_argument("url")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--strict", action="store_true", help="Exit 1 para crit/warn; 2 para análise incompleta")
    ap.add_argument("--confirm-ownership", action="store_true",
                    help="Obrigatório: declara que o app é seu ou você tem autorização escrita para testar")
    a = ap.parse_args(argv)
    if not a.confirm_ownership:
        ap.error("recusado: passe --confirm-ownership apenas para apps seus/autorizados")

    base = a.url.rstrip("/")
    is_https = base.startswith("https://")
    findings = []

    def incomplete(rule, path, reason):
        findings.append({"severity": "info", "category": "coverage", "rule": rule,
                         "message": f"{path}: {reason}"})

    try:
        status, headers, cookies, body, truncated = _get(base + "/")
    except (OSError, HTTPException, ValueError) as exc:
        print(f"shipcheck: falha na requisição inicial: {exc}", file=sys.stderr)
        return 3
    if 300 <= status < 400:
        print("shipcheck: URL redirecionou; destino não verificado, informe a URL final autorizada", file=sys.stderr)
        return 2
    if status != 200:
        incomplete("request-failed", "/", f"página inicial não verificada (HTTP {status})")
    if truncated:
        incomplete("response-truncated", "/", f"resposta truncada em {BODY_LIMIT} bytes")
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
            st, _h, _c, b, truncated = _get(base + path)
        except (OSError, HTTPException, ValueError) as exc:
            incomplete("request-failed", path, f"requisição falhou ({type(exc).__name__})")
            continue
        if truncated:
            incomplete("response-truncated", path, f"resposta truncada em {BODY_LIMIT} bytes")
        if st >= 500 or st in (206, 408, 429):
            incomplete("request-failed", path, f"não verificado (HTTP {st})")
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
    if a.strict and any(f["category"] == "coverage" for f in findings):
        return 2
    return 1 if a.strict and any(f["severity"] in ("crit", "warn") for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
