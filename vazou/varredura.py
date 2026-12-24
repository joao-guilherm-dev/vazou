"""Percorre arquivos, histórico do Git ou o que está em staging e aplica as regras."""

import fnmatch
import hashlib
import os
import re
import subprocess  # nosec: só chama o git, sem shell
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from .regras import AVISO, CARTOES_DE_TESTE, REGRAS, Regra

IGNORAR_PASTAS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".mypy_cache",
                  ".pytest_cache", ".ruff_cache", "vendor", "site-packages"}
IGNORAR_ARQUIVOS = ("*.lock", "package-lock.json", "pnpm-lock.yaml", "*.min.js", "*.min.css", "*.map", "*.svg",
                    "go.sum", ".vazou-baseline.json")
LIMITE_BYTES = 2_000_000
LIMITE_LINHA = 5_000
MARCA = "vazou:ignorar"
# Senha em teste ou documentação costuma ser inventada: continua aparecendo, mas como aviso
TESTE_OU_DOC = re.compile(r"(?i)(^|/)(tests?|testes?|specs?|docs?|examples?|exemplos?|fixtures?)/|"
                          r"(^|/)(test_|conftest)[^/]*$|[._](test|spec)\.\w+$|_test\.\w+$|\.(md|rst|example|exemplo)$")


@dataclass(frozen=True)
class Achado:
    regra: Regra
    arquivo: str
    linha: int
    coluna: int
    valor: str
    commit: str = ""
    autor: str = ""
    data: str = ""

    @property
    def gravidade(self) -> str:
        generica = self.regra.id in ("senha-no-codigo", "url-com-senha")
        return AVISO if generica and TESTE_OU_DOC.search(self.arquivo) else self.regra.gravidade

    @property
    def mascarado(self) -> str:
        """Nunca mostra o segredo inteiro: log de CI público também é vazamento."""
        if self.regra.lgpd:
            return "".join("*" if c.isalnum() and i < len(self.valor) - 2 else c for i, c in enumerate(self.valor))
        visivel = 4 if len(self.valor) >= 16 else 2 if len(self.valor) >= 10 else 0
        return self.valor[:visivel] + "*" * min(12, len(self.valor) - visivel)

    @property
    def impressao(self) -> str:
        """Identifica o achado sem guardar o valor. Não muda se a linha mudar de lugar."""
        return hashlib.sha256(f"{self.regra.id}\0{self.arquivo}\0{self.valor}".encode()).hexdigest()[:24]


class ErroDoGit(RuntimeError):
    pass


def procurar(texto: str) -> Iterator[tuple[Regra, int, str]]:
    """Aplica as regras a uma linha. Cada trecho conta uma vez, na regra mais específica."""
    if len(texto) > LIMITE_LINHA or MARCA in texto:
        return
    minusculo = texto.lower()
    ocupados: list[tuple[int, int]] = []
    for regra in REGRAS:
        if not any(g in minusculo for g in regra.gatilhos):
            continue
        for m in regra.padrao.finditer(texto):
            grupo = "v" if "v" in m.groupdict() else 0
            valor, (ini, fim) = m.group(grupo), m.span(grupo)
            if any(ini < f and fim > i for i, f in ocupados):
                continue
            if regra.valida and not regra.valida(valor):
                continue
            if regra.id == "cartao" and re.sub(r"\D", "", valor) in CARTOES_DE_TESTE:
                continue
            ocupados.append((ini, fim))
            yield regra, ini + 1, valor


class Filtro:
    """Arquivos a pular: lista embutida + padrões do .vazouignore (um glob por linha)."""

    def __init__(self, raiz: Path):
        arquivo = raiz / ".vazouignore"
        linhas = arquivo.read_text(encoding="utf-8").splitlines() if arquivo.is_file() else []
        self.padroes = [p.strip().rstrip("/") for p in linhas if p.strip() and not p.startswith("#")]

    def pula(self, caminho: str) -> bool:
        partes = caminho.split("/")
        if IGNORAR_PASTAS.intersection(partes[:-1]) or any(fnmatch.fnmatch(partes[-1], p) for p in IGNORAR_ARQUIVOS):
            return True
        return any(fnmatch.fnmatch(caminho, p) or fnmatch.fnmatch(partes[-1], p) or caminho.startswith(p + "/")
                   for p in self.padroes)


def _decodificar(bruto: bytes) -> str | None:
    if bruto[:2] in (b"\xff\xfe", b"\xfe\xff"):  # UTF-16: padrão do ">" no PowerShell 5.1
        return bruto.decode("utf-16", errors="replace")
    if b"\0" in bruto[:8000]:
        return None
    return bruto.decode("utf-8", errors="replace")


def _listar(raiz: Path) -> Iterator[Path]:
    for pasta, subpastas, nomes in os.walk(raiz):
        subpastas[:] = sorted(d for d in subpastas if d not in IGNORAR_PASTAS)
        for nome in sorted(nomes):
            yield Path(pasta) / nome


def varrer_pasta(raiz: Path) -> Iterator[Achado]:
    filtro = Filtro(raiz if raiz.is_dir() else raiz.parent)
    if raiz.is_file():
        arquivos: Iterable[Path] = [raiz]
        base = raiz.parent
    else:
        base = raiz
        arquivos = _listar(raiz)
    for caminho in arquivos:
        relativo = caminho.relative_to(base).as_posix()
        if caminho.is_symlink() or filtro.pula(relativo):
            continue
        try:
            if caminho.stat().st_size > LIMITE_BYTES:
                continue
            texto = _decodificar(caminho.read_bytes())
        except OSError:
            continue
        for n, linha in enumerate((texto or "").splitlines(), 1):
            for regra, coluna, valor in procurar(linha):
                yield Achado(regra, relativo, n, coluna, valor)


_HUNK = re.compile(r"^@@ -\S+ \+(\d+)")
_SEPARADOR = "\x01vazou\x01"


def _ler_diff(raiz: Path, comando: list[str]) -> Iterator[Achado]:
    """Lê a saída do git em fluxo, então repositório grande não precisa caber na memória."""
    filtro = Filtro(raiz)
    fixos = ["--no-color", "--no-ext-diff", "--no-textconv", "--unified=0", "--src-prefix=a/", "--dst-prefix=b/"]
    processo = subprocess.Popen(  # noqa: S603
        ["git", "-C", str(raiz), "-c", "core.quotepath=off", *comando, *fixos],  # noqa: S607
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    commit = autor = data = arquivo = ""
    numero, no_cabecalho = 0, True
    for bruto in processo.stdout:
        linha = bruto.decode("utf-8", errors="replace").rstrip("\r\n")
        if linha.startswith(_SEPARADOR):
            commit, autor, data = linha[len(_SEPARADOR):].split("\x01")
        elif linha.startswith("diff --git "):
            no_cabecalho, arquivo = True, ""
        elif no_cabecalho and linha.startswith("+++ "):
            alvo = linha[4:].rstrip("\t").strip('"')
            arquivo = "" if alvo == "/dev/null" or filtro.pula(alvo[2:]) else alvo[2:]
        elif m := _HUNK.match(linha):
            numero, no_cabecalho = int(m.group(1)), False
        elif linha.startswith("+") and not no_cabecalho:
            if arquivo:
                for regra, coluna, valor in procurar(linha[1:]):
                    yield Achado(regra, arquivo, numero, coluna, valor, commit, autor, data)
            numero += 1
    erro = processo.stderr.read().decode("utf-8", errors="replace").strip()
    if processo.wait():
        raise ErroDoGit(erro or "o git falhou")


def varrer_historico(raiz: Path) -> list[Achado]:
    """Todos os commits de todas as branches. Fica com o commit mais antigo de cada segredo."""
    comando = ["log", "--all", "--reverse", "--date-order", "-p", "--diff-merges=off", "--root",
               f"--format={_SEPARADOR}%H%x01%an%x01%as"]
    unicos: dict[str, Achado] = {}
    for a in _ler_diff(raiz, comando):
        unicos.setdefault(a.impressao, a)
    return list(unicos.values())


def varrer_staging(raiz: Path) -> list[Achado]:
    return list(_ler_diff(raiz, ["diff", "--cached"]))
