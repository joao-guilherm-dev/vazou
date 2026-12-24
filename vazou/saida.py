"""Formatos de saída: terminal, JSON e SARIF (aba Security do GitHub)."""

import json
import os
from collections import Counter

from . import __version__
from .regras import AVISO, GRAVE, MEDIO, REGRAS
from .varredura import Achado

ORDEM = {GRAVE: 0, MEDIO: 1, AVISO: 2}
_COR = {GRAVE: "\x1b[1;31m", MEDIO: "\x1b[33m", AVISO: "\x1b[36m"}


def limpar(texto: str) -> str:
    """Nome de arquivo e autor vêm do repositório: sem sequência de escape no terminal."""
    return "".join(c if c.isprintable() else "?" for c in texto)


def terminal(achados: list[Achado], origem: str, segundos: float, cor: bool) -> str:
    def pinta(codigo: str, texto: str) -> str:
        return f"{codigo}{texto}\x1b[0m" if cor else texto

    linhas = [""]
    for a in achados:
        quando = f"  {a.commit[:8]} {a.data} {limpar(a.autor)}" if a.commit else ""
        linhas.append(f"  {pinta(_COR[a.gravidade], a.gravidade.upper().ljust(5))} "
                      f"{pinta(chr(27) + '[1m', a.regra.nome)}  {limpar(a.mascarado)}")
        linhas.append(f"        {limpar(a.arquivo)}:{a.linha}{quando}")
        linhas.append(f"        {a.regra.o_que_fazer}\n")
    if achados:
        por = Counter(a.gravidade for a in achados)
        contagem = ", ".join(f"{por[g]} {g}" for g in ORDEM if por[g])
        linhas.append(f"  {len(achados)} achado(s) em {origem} ({contagem}) em {segundos:.1f}s")
    else:
        linhas.append(f"  Nada vazou em {origem}. ({segundos:.1f}s)")
    return "\n".join(linhas) + "\n"


def em_json(achados: list[Achado]) -> str:
    return json.dumps([{
        "regra": a.regra.id, "nome": a.regra.nome, "gravidade": a.gravidade, "arquivo": a.arquivo,
        "linha": a.linha, "valor_mascarado": a.mascarado, "commit": a.commit or None, "autor": a.autor or None,
        "data": a.data or None, "lgpd": a.regra.lgpd, "impressao": a.impressao,
    } for a in achados], ensure_ascii=False, indent=2)


def em_sarif(achados: list[Achado]) -> str:
    nivel = {GRAVE: "error", MEDIO: "warning", AVISO: "note"}
    nota = {GRAVE: "8.5", MEDIO: "5.5", AVISO: "2.0"}
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "vazou", "version": __version__, "informationUri": "https://github.com/joao-guilherm-dev/vazou",
                "rules": [{"id": r.id, "name": r.nome, "shortDescription": {"text": r.nome},
                           "help": {"text": r.o_que_fazer}, "defaultConfiguration": {"level": nivel[r.gravidade]},
                           "properties": {"security-severity": nota[r.gravidade],
                                          "tags": ["security", *(["lgpd"] if r.lgpd else [])]}} for r in REGRAS]}},
            "results": [{
                "ruleId": a.regra.id, "level": nivel[a.gravidade],
                "message": {"text": f"{a.regra.nome}: {a.mascarado}. {a.regra.o_que_fazer}"
                            + (f" (commit {a.commit[:8]})" if a.commit else "")},
                "partialFingerprints": {"vazou/v1": a.impressao},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": a.arquivo},
                                                    "region": {"startLine": a.linha, "startColumn": a.coluna}}}],
            } for a in achados]}]}, ensure_ascii=False, indent=2)


def usa_cor(fluxo) -> bool:
    return fluxo.isatty() and "NO_COLOR" not in os.environ
