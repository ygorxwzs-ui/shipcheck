#!/usr/bin/env python3
"""Gera um rascunho de relatório ship/no-ship a partir do JSON do scan.py.

    python scripts/scan.py <alvo> --json > findings.json
    python scripts/report.py findings.json          # ou: ... | python scripts/report.py -

O rascunho NÃO substitui as checagens de runtime (checklist.md) — ele organiza
os achados estáticos no template; o agente completa evidência/verificação.
Exit: 0 se nenhum crit, 1 se houver crit (no-ship pelo estático).
"""
import json
import sys
from collections import Counter


def render(findings):
    crits = [f for f in findings if f["severity"] == "crit"]
    verdict = "NO-SHIP (sinais críticos a confirmar)" if crits else "AGUARDANDO VERIFICAÇÕES"
    lines = [
        f"# ShipCheck — relatório (rascunho do scanner)",
        f"**Veredito estático: {verdict}** · {len(findings)} sinal(is), {len(crits)} crítico(s)",
        "",
        "| Sev | Categoria/Regra | Arquivo:Linha | Sinal |",
        "|---|---|---|---|",
    ]
    for f in findings:
        lines.append(f"| {f['severity']} | {f['category']}/{f['rule']} | {f['file']}:{f['line']} | {f['message']} |")
    if not findings:
        lines.append("| — | — | — | Nenhum sinal estático. Runtime ainda não verificado. |")
    by_cat = Counter(f["category"] for f in findings)
    static_cats = ["segredo", "http", "injeção", "webhook", "cors", "debug", "deploy", "deps", "auth", "ssrf"]
    covered = [c for c in static_cats if by_cat.get(c)]
    clean = [c for c in static_cats if not by_cat.get(c)]
    lines += ["", "## Contagem por categoria",
              ", ".join(f"{k}: {v}" for k, v in sorted(by_cat.items())) or "—",
              "", "## Cobertura (coverage ledger)",
              f"- Sinais recebidos no JSON: categorias com sinais — {', '.join(covered) or 'nenhuma'};",
              f"  sem sinais registrados — {', '.join(clean)}.",
              "- Este relatório não verifica quais arquivos ou regras foram efetivamente analisados.",
              "- Runtime NÃO executado por este relatório: RLS/regras (teste anon), IDOR entre contas,",
              "  escalação de privilégio, assinatura de webhook, rate limit real, headers ao vivo",
              "  — rode scripts/probes.py e scripts/live_check.py (refs/checklist.md) e anexe as evidências."]
    return "\n".join(lines), bool(crits)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        src = sys.stdin.read() if not argv or argv[0] == "-" else open(argv[0], encoding="utf-8").read()
        findings = json.loads(src)
        if not isinstance(findings, list) or not all(isinstance(f, dict) for f in findings):
            raise ValueError("findings must be a list of objects")
        report, has_crit = render(findings)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"shipcheck: cannot read findings: {exc}", file=sys.stderr)
        return 2
    print(report)
    return 1 if has_crit else 0


if __name__ == "__main__":
    sys.exit(main())
