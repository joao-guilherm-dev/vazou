"""Nenhum segredo de exemplo fica escrito inteiro aqui: são montados em tempo de execução.

Assim o próprio vazou (e a proteção de push do GitHub) não acusa este arquivo.
"""

import json
import random
import string
import subprocess

import pytest

from vazou.cli import BASELINE, main
from vazou.documentos import cartao_valido, cnpj_valido, cpf_valido
from vazou.regras import POR_ID, REGRAS
from vazou.varredura import procurar, varrer_historico, varrer_pasta

rnd = random.Random(42)


def aleatorio(n, letras=string.ascii_letters + string.digits):
    return "".join(rnd.choice(letras) for _ in range(n))


def gerar_cpf():
    base = aleatorio(9, string.digits)
    n = next(base + f"{d:02d}" for d in range(100) if cpf_valido(base + f"{d:02d}"))
    return f"{n[:3]}.{n[3:6]}.{n[6:9]}-{n[9:]}"


HEXA = "0123456789abcdef"
SENHA = "Zk9" + "#vQ2" + "mWx7Lp"
AMOSTRAS = {
    "chave-privada": "-----BEGIN RSA " + "PRIVATE KEY-----",
    "aws": "AKIA" + aleatorio(16, string.ascii_uppercase + "234567"),
    "github": "ghp_" + aleatorio(36),
    "gitlab": "glpat-" + aleatorio(20),
    "google": "AIza" + aleatorio(35),
    "ia": "sk-" + "ant-" + aleatorio(40),
    "stripe": "sk_" + "live_" + aleatorio(24),
    "mercado-pago": "APP_USR-" + aleatorio(16, "123456789") + "-010203-" + aleatorio(32, HEXA) + "-123456",
    "slack": "xoxb-" + aleatorio(30),
    "webhook": "https://discord.com/api/" + "webhooks/" + aleatorio(18, "123456789") + "/" + aleatorio(60),
    "telegram": aleatorio(9, "123456789") + ":AA" + aleatorio(33),
    "sendgrid": "SG." + aleatorio(22) + "." + aleatorio(43),
    "azure-storage": "AccountKey=" + aleatorio(86) + "==",
    "jwt": "eyJ" + aleatorio(20) + ".eyJ" + aleatorio(40) + "." + aleatorio(40),
    "url-com-senha": "postgresql://app:" + SENHA.replace("#", "!") + "@db:5432/x",
    "senha-no-codigo": "DB_PASSWORD = '" + SENHA + "'",
    "cpf": gerar_cpf(),
    "cpf-sem-pontos": '"cpf": "' + gerar_cpf().replace(".", "").replace("-", "") + '"',
    "cnpj": "12.ABC.345/" + "01DE-35",
    "cartao": "4539 1488 " + "0343 6467",
}


def ids(texto):
    return [r.id for r, _, _ in procurar(texto)]


def test_toda_regra_tem_amostra():
    assert set(AMOSTRAS) == {r.id for r in REGRAS} == set(POR_ID)


@pytest.mark.parametrize("regra", AMOSTRAS)
@pytest.mark.parametrize("moldura", ["{}", "  valor: {} ", "x({})", "{},"])
def test_encontra_uma_vez_e_na_regra_certa(regra, moldura):
    assert ids(moldura.format(AMOSTRAS[regra])) == [regra]


@pytest.mark.parametrize("linha", [
    "password = os.environ['DB_PASSWORD']", 'senha = "${DB_PASSWORD}"', "SECRET_KEY: ${SECRET_KEY:?defina}",
    'password = "changeme"', 'api_key = "sua-chave-aqui"', "token = '<seu token>'", 'senha: "********"',
    'password_field = "campo-de-senha"', "postgres://user:${SENHA}@db/x", "postgres://postgres:postgres@localhost/x",
    "CPF 123.456.789-00", "111.111.111-11", "CNPJ 12.345.678/0001-00", "4242 4242 4242 4242", "4539148803436468",
    'label = "password"', 'senha="2026-09-15"',
    "sha256-" + "a1b2" * 10, "id = 1234567890123456789012", '"keyboard": "qwerty-layout"',
    'monkey = "Abc123def456"', "AKIAIOSFODNN7" + "EXAMPLE", "123-456-789",
])
def test_nao_acusa(linha):
    assert ids(linha) == []


def test_marca_de_ignorar():
    assert ids(AMOSTRAS["github"] + "  # vazou:ignorar") == []


# --- documentos ---

def test_cnpj_alfanumerico_exemplo_oficial_da_receita():
    assert cnpj_valido("12.ABC.345/01DE-35")
    assert not cnpj_valido("12.ABC.345/01DE-36")
    assert not cnpj_valido("12.ABD.345/01DE-35")


def test_cnpj_numerico_continua_valendo():
    assert cnpj_valido("00.000.000/0001-91")  # Banco do Brasil


@pytest.mark.parametrize("posicao", range(11))
def test_cpf_com_um_digito_trocado_e_recusado(posicao):
    n = list(gerar_cpf().replace(".", "").replace("-", ""))
    assert cpf_valido("".join(n))
    n[posicao] = str((int(n[posicao]) + 1) % 10)
    assert not cpf_valido("".join(n))


def test_luhn():
    assert cartao_valido("4242 4242 4242 4242") and not cartao_valido("4242 4242 4242 4241")


# --- arquivos e git ---

def git(pasta, *args):
    subprocess.run(["git", "-C", str(pasta), "-c", "user.name=Ana", "-c", "user.email=a@x", *args],
                   check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    pasta = tmp_path / "repo"
    pasta.mkdir()
    git(pasta, "init", "-q", "-b", "main")
    (pasta / "config.py").write_text("x = 1\nTOKEN = '" + AMOSTRAS["github"] + "'\n", encoding="utf-8")
    git(pasta, "add", ".")
    git(pasta, "commit", "-qm", "um")
    (pasta / "config.py").write_text("x = 1\nTOKEN = os.environ['TOKEN']\n", encoding="utf-8")
    git(pasta, "commit", "-qam", "removi o token, ninguém viu")
    return pasta


def test_segredo_apagado_continua_no_historico(repo):
    assert list(varrer_pasta(repo)) == []
    [a] = varrer_historico(repo)
    assert (a.regra.id, a.arquivo, a.linha, a.autor) == ("github", "config.py", 2, "Ana")


def test_historico_ve_outras_branches(repo):
    git(repo, "checkout", "-qb", "teste-secreto")
    (repo / "configuração.yml").write_text(AMOSTRAS["aws"], encoding="utf-8")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "dois")
    git(repo, "checkout", "-q", "main")
    assert {a.arquivo for a in varrer_historico(repo)} == {"config.py", "configuração.yml"}


def test_linha_que_imita_cabecalho_do_diff(repo):
    (repo / "a.txt").write_text("++ b/node_modules/x\n" + AMOSTRAS["gitlab"] + "\n", encoding="utf-8")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "tres")
    assert ("a.txt", 2) in {(a.arquivo, a.linha) for a in varrer_historico(repo)}


def test_staged_barra_antes_do_commit(repo, capsys):
    (repo / "novo.env").write_text("K=" + AMOSTRAS["stripe"], encoding="utf-8")
    assert main([str(repo), "--staged"]) == 0
    git(repo, "add", ".")
    assert main([str(repo), "--staged"]) == 1
    assert AMOSTRAS["stripe"] not in capsys.readouterr().out


def test_ignora_binario_pasta_e_vazouignore(tmp_path):
    for nome in ("node_modules/a.js", "legado/b.txt", "c.txt"):
        (tmp_path / nome).parent.mkdir(exist_ok=True)
        (tmp_path / nome).write_text(AMOSTRAS["aws"], encoding="utf-8")
    (tmp_path / "d.bin").write_bytes(b"\0\0" + AMOSTRAS["aws"].encode())
    (tmp_path / ".vazouignore").write_text("# antigo\nlegado/\n", encoding="utf-8")
    assert [a.arquivo for a in varrer_pasta(tmp_path)] == ["c.txt"]


def test_le_utf16_do_powershell(tmp_path):
    (tmp_path / "s.txt").write_text(AMOSTRAS["aws"], encoding="utf-16")
    assert len(list(varrer_pasta(tmp_path))) == 1


def test_senha_em_teste_vira_aviso(tmp_path):
    (tmp_path / "tests").mkdir()
    for nome in ("app.py", "tests/app.py"):
        (tmp_path / nome).write_text(AMOSTRAS["senha-no-codigo"], encoding="utf-8")
    assert {a.arquivo: a.gravidade for a in varrer_pasta(tmp_path)} == {"app.py": "medio", "tests/app.py": "baixo"}


# --- saída ---

@pytest.mark.parametrize("formato", ["terminal", "json", "sarif"])
@pytest.mark.parametrize("regra", AMOSTRAS)
def test_nunca_imprime_o_segredo(tmp_path, capsys, formato, regra):
    (tmp_path / "x.txt").write_text(AMOSTRAS[regra], encoding="utf-8")
    assert main([str(tmp_path), "--formato", formato]) == 1
    if regra != "chave-privada":  # aqui o achado é só o cabeçalho, que não é segredo
        [a] = varrer_pasta(tmp_path)
        assert a.valor not in capsys.readouterr().out


def test_sarif_tem_o_que_o_github_exige(tmp_path):
    (tmp_path / "x.txt").write_text("\n" + AMOSTRAS["cpf"], encoding="utf-8")
    destino = tmp_path / "saida.sarif"
    main([str(tmp_path / "x.txt"), "--formato", "sarif", "--saida", str(destino)])
    execucao = json.loads(destino.read_text(encoding="utf-8"))["runs"][0]
    [r] = execucao["results"]
    assert r["locations"][0]["physicalLocation"]["region"]["startLine"] == 2
    assert r["ruleId"] in {x["id"] for x in execucao["tool"]["driver"]["rules"]}


def test_baseline_so_acusa_o_que_e_novo(tmp_path):
    (tmp_path / "velho.txt").write_text(AMOSTRAS["aws"], encoding="utf-8")
    assert main([str(tmp_path), "--criar-baseline"]) == 0
    assert AMOSTRAS["aws"] not in (tmp_path / BASELINE).read_text(encoding="utf-8")
    assert main([str(tmp_path)]) == 0
    (tmp_path / "novo.txt").write_text(AMOSTRAS["github"], encoding="utf-8")
    assert main([str(tmp_path)]) == 1


def test_filtros_e_erros(tmp_path):
    (tmp_path / "x.txt").write_text(AMOSTRAS["cnpj"], encoding="utf-8")
    assert main([str(tmp_path), "--minimo", "medio"]) == 0
    assert main([str(tmp_path), "--so-lgpd"]) == 1
    assert main([str(tmp_path / "nada")]) == 2
    assert main([str(tmp_path), "--historico"]) == 2  # não é repositório
