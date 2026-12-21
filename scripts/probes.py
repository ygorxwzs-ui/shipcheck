#!/usr/bin/env python3
r"""Sondas de runtime SEGURAS para auditoria autorizada (ShipCheck).

Uso exige --confirm-ownership (Declaro que este app é meu / tenho autorização).
Todas as sondas são de leitura ou usam as contas de teste informadas; nada aqui
coleta dado de usuário real. Classificadores são puros e testados em tests/.

Exemplos:
  # banco como anon (chave pública do frontend, sem token de usuário)
  python scripts/probes.py anon-get --url "$SUPABASE_URL/rest/v1/pacientes?select=*" \
      --apikey "$ANON_KEY" --confirm-ownership

  # IDOR com dois tokens de teste
  python scripts/probes.py idor --base http://localhost:8080 --path /api/pacientes/{id} \  # shipcheck:allow (regex/literal de detecção)
      --id-do-a 1 --token-a "$TOKEN_A" --token-b "$TOKEN_B" --confirm-ownership

  # webhook forjado (sem assinatura): deve ser rejeitado
  python scripts/probes.py webhook-forge --url http://localhost:8080/api/webhooks/stripe \  # shipcheck:allow (regex/literal de detecção)
      --payload '{"type":"checkout.session.completed"}' --confirm-ownership
"""
import argparse
import json
import sys
import urllib.error
import urllib.request


def classify_anon(status: int, body_len: int) -> str:
    if status == 200 and body_len > 2:
        return "EXPOSTO: anon leu dados — bloqueador (verifique se são só linhas de teste; pare aqui)"
    if status in (401, 403):
        return "FECHADO: anon recusado"
    if status == 200:
        return "FECHADO: 200 vazio (nenhuma linha visível ao anon)"
    return f"INCONCLUSIVO: HTTP {status} — confirme manualmente"


def classify_idor(status_a: int, status_b: int) -> str:
    if status_a == 200 and status_b == 200:
        return "EXPOSTO: B leu o registro da A — IDOR/bloqueador"
    if status_a == 200 and status_b in (401, 403, 404):
        return "FECHADO: B recusado no registro da A"
    return f"INCONCLUSIVO: A={status_a} B={status_b} — revise o cenário (IDs existem? token válido?)"


def classify_webhook(status: int) -> str:
    if status in (400, 401, 403):
        return "FECHADO: forjado rejeitado sem assinatura válida"
    if 200 <= status < 300:
        return "SUSPEITO: aceitou sem assinatura — confirme se houve MUDANÇA DE ESTADO; se houve, bloqueador"
    return f"INCONCLUSIVO: HTTP {status} — confira os logs do handler"


def _request(url, method="GET", headers=None, body=None):
    req = urllib.request.Request(url, method=method, headers=headers or {}, data=body)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except urllib.error.URLError as e:
        print(f"ERRO DE REDE: {e.reason}", file=sys.stderr)
        raise SystemExit(3)


def main(argv=None):
    ap = argparse.ArgumentParser(description="ShipCheck: sondas de runtime seguras (requer titularidade declarada).")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("anon-get", help="GET como anon com a chave pública")
    p.add_argument("--url", required=True); p.add_argument("--apikey", required=True)

    p = sub.add_parser("idor", help="Teste duas-contas: B tenta ler o registro da A")
    p.add_argument("--base", required=True); p.add_argument("--path", required=True, help="Ex.: /api/pacientes/{id}")
    p.add_argument("--id-do-a", required=True); p.add_argument("--token-a", required=True); p.add_argument("--token-b", required=True)

    p = sub.add_parser("webhook-forge", help="POST forjado sem assinatura")
    p.add_argument("--url", required=True); p.add_argument("--payload", required=True)

    ap.add_argument("--confirm-ownership", action="store_true",
                    help="Obrigatório: declara que o app é seu ou você tem autorização escrita para testar")

    a = ap.parse_args(argv)
    if not a.confirm_ownership:
        ap.error("recusado: passe --confirm-ownership apenas para apps seus/autorizados, com contas de teste")

    if a.cmd == "anon-get":
        status, body = _request(a.url, headers={"apikey": a.apikey, "Authorization": f"Bearer {a.apikey}"})
        print(f"HTTP {status} ({len(body)} bytes) -> {classify_anon(status, len(body))}")
    elif a.cmd == "idor":
        path = a.path.replace("{id}", a.id_do_a)
        sa, _ = _request(a.base.rstrip("/") + path, headers={"Authorization": f"Bearer {a.token_a}"})
        sb, _ = _request(a.base.rstrip("/") + path, headers={"Authorization": f"Bearer {a.token_b}"})
        print(f"A={sa} B={sb} -> {classify_idor(sa, sb)}")
    elif a.cmd == "webhook-forge":
        status, _ = _request(a.url, method="POST",
                             headers={"Content-Type": "application/json"},
                             body=a.payload.encode())
        print(f"HTTP {status} -> {classify_webhook(status)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
