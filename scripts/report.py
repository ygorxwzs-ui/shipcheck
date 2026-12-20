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
    verdict = "NO-SHIP" if crits else "SHIP (pendente de runtime)"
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
    lines += ["", "## Contagem por categoria",
              ", ".join(f"{k}: {v}" for k, v in sorted(by_cat.items())) or "—",
              "", "## Não verificado pelo scanner",
              "- RLS/regras de banco (teste anon), IDOR entre contas, escalação de privilégio,",
              "  assinatura de webhook em runtime, rate limit real — ver references/checklist.md."]
    return "\n".join(lines), bool(crits)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    src = sys.stdin.read() if not argv or argv[0] == "-" else open(argv[0], encoding="utf-8").read()
    findings = json.loads(src or "[]")
    report, has_crit = render(findings)
    print(report)
    return 1 if has_crit else 0


if __name__ == "__main__":
    sys.exit(main())
