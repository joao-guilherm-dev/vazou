"""Linha de comando."""

import argparse
import json
import sys
import time
from pathlib import Path

from . import __version__
from .saida import ORDEM, em_json, em_sarif, terminal, usa_cor
from .varredura import ErroDoGit, varrer_historico, varrer_pasta, varrer_staging

BASELINE = ".vazou-baseline.json"


def main(argv: list[str] | None = None) -> int:
    for fluxo in (sys.stdout, sys.stderr):  # console do Windows em cp1252
        if hasattr(fluxo, "reconfigure"):
            fluxo.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser(
        prog="vazou", description="Acha segredos e dados pessoais brasileiros no código e no histórico do Git.",
        epilog="Códigos de saída: 0 nada encontrado, 1 há achados, 2 erro de uso ou do git.")
    p.add_argument("caminho", nargs="?", default=".", type=Path, help="pasta ou arquivo (padrão: pasta atual)")
    modo = p.add_mutually_exclusive_group()
    modo.add_argument("--historico", action="store_true", help="todos os commits de todas as branches")
    modo.add_argument("--staged", action="store_true", help="só o que está prestes a virar commit (pre-commit)")
    p.add_argument("--formato", choices=("terminal", "json", "sarif"), default="terminal")
    p.add_argument("--saida", type=Path, help="grava em arquivo em vez de imprimir")
    p.add_argument("--minimo", choices=tuple(ORDEM), default="baixo", help="gravidade mínima (padrão: baixo)")
    p.add_argument("--so-lgpd", action="store_true", help="só dados pessoais e financeiros")
    p.add_argument("--criar-baseline", action="store_true", help=f"aceita os achados atuais em {BASELINE}")
    p.add_argument("--version", action="version", version=__version__)
    args = p.parse_args(argv)

    if not args.caminho.exists():
        print(f"erro: {args.caminho} não existe", file=sys.stderr)
        return 2
    pasta = args.caminho if args.caminho.is_dir() else args.caminho.parent
    inicio = time.perf_counter()
    try:
        if args.historico:
            achados, origem = varrer_historico(pasta), "todo o histórico"
        elif args.staged:
            achados, origem = varrer_staging(pasta), "staging"
        else:
            achados, origem = list(varrer_pasta(args.caminho)), str(args.caminho.resolve().name)
        arquivo = pasta / BASELINE
        aceitos = set(json.loads(arquivo.read_text(encoding="utf-8"))) if arquivo.is_file() else set()
    except (ErroDoGit, OSError) as erro:
        print(f"erro: {erro}", file=sys.stderr)
        return 2
    except ValueError:
        print(f"erro: {BASELINE} não é um JSON válido", file=sys.stderr)
        return 2

    if args.criar_baseline:
        arquivo.write_text(json.dumps(sorted(aceitos | {a.impressao for a in achados}), indent=1) + "\n",
                           encoding="utf-8")
        print(f"{len(achados)} achado(s) aceitos em {arquivo}. Só hashes foram gravados, nenhum valor.")
        return 0

    achados = [a for a in achados if a.impressao not in aceitos and ORDEM[a.gravidade] <= ORDEM[args.minimo]
               and (a.regra.lgpd or not args.so_lgpd)]
    achados.sort(key=lambda a: (ORDEM[a.gravidade], a.arquivo, a.linha))
    if args.formato == "terminal":
        texto = terminal(achados, origem, time.perf_counter() - inicio, not args.saida and usa_cor(sys.stdout))
    else:
        texto = (em_json if args.formato == "json" else em_sarif)(achados)
    if args.saida:
        args.saida.write_text(texto, encoding="utf-8")
        print(f"{len(achados)} achado(s). Gravado em {args.saida}")
    else:
        print(texto)
    return 1 if achados else 0
