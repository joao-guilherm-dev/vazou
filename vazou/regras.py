"""Regras de detecção. Cada uma tem um regex específico e, quando dá, uma validação."""

import math
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass

from .documentos import cartao_valido, cnpj_valido, cpf_valido

GRAVE, MEDIO, AVISO = "alto", "medio", "baixo"


@dataclass(frozen=True)
class Regra:
    id: str
    nome: str
    gravidade: str
    padrao: re.Pattern[str]
    # Texto que precisa existir na linha (minúsculo) para valer a pena rodar o regex
    gatilhos: tuple[str, ...]
    o_que_fazer: str
    valida: Callable[[str], bool] | None = None
    lgpd: bool = False


def entropia(texto: str) -> float:
    """Entropia de Shannon em bits por caractere: senha aleatória é alta, palavra é baixa."""
    if not texto:
        return 0.0
    return -sum(n / len(texto) * math.log2(n / len(texto)) for n in Counter(texto).values())


FALSOS = re.compile(
    r"(?i)example|exemplo|placeholder|change[-_ ]?(?:me|this)|troque|altere|dummy|fake|(?:minha|sua|seu|your)[-_ ]|"
    r"redacted|insira|coloque|xxxx|\*\*\*|\.\.\.|^test|^teste|^(senha|password|secret|token|none|null|true|false|"
    r"undefined|admin|postgres|root|user|string|str)$|^(.)\2+$|"
    r"^\d{4}-\d{2}-\d{2}")
# Referência a variável ou chamada de função não é segredo: ${X}, {{ x }}, os.environ, $env:X, <token>
REFERENCIA = re.compile(r"^[\"']?(\$|%|\{|<|#\{)|environ|getenv|process\.env|secrets\.|config\.|settings\.|"
                        r"\w\(|\{\w*\}|\$\{")


def nao_e_exemplo(valor: str) -> bool:
    return not FALSOS.search(valor) and not REFERENCIA.search(valor)


def _senha_forte(valor: str) -> bool:
    """Valor atribuído a uma variável com nome de segredo: precisa parecer um segredo de verdade."""
    if not nao_e_exemplo(valor):
        return False
    classes = sum(bool(re.search(c, valor)) for c in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    return classes >= 2 and entropia(valor) >= (3.0 if len(valor) >= 12 else 2.5)


def _r(ident, nome, gravidade, padrao, gatilhos, fazer, valida=nao_e_exemplo, lgpd=False) -> Regra:
    return Regra(ident, nome, gravidade, re.compile(padrao), tuple(gatilhos), fazer, valida, lgpd)


_REVOGAR = "Revogue e gere outra. Apagar do código não basta: ela continua no histórico."

# Quando o regex tem o grupo "v", só ele é o segredo; o resto é contexto.
REGRAS: tuple[Regra, ...] = (
    _r("chave-privada", "Chave privada", GRAVE,
       r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----", ["-----begin"],
       "Gere outro par de chaves e remova a pública antiga dos servidores.", None),
    _r("aws", "Chave de acesso AWS", GRAVE, r"\b(?P<v>(?:AKIA|ASIA)[A-Z2-7]{16})\b", ["akia", "asia"],
       "Desative a chave no IAM e confira o CloudTrail."),
    _r("github", "Token do GitHub", GRAVE, r"\b(?P<v>gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b",
       ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"], _REVOGAR),
    _r("gitlab", "Token do GitLab", GRAVE, r"\b(?P<v>glpat-[A-Za-z0-9_\-]{20,})", ["glpat-"], _REVOGAR),
    _r("google", "Chave de API do Google", GRAVE, r"\b(?P<v>AIza[A-Za-z0-9_\-]{35})(?![A-Za-z0-9_\-])", ["aiza"],
       "Restrinja a chave por domínio e API no console, ou gere outra. No Firebase web ela é pública por design."),
    _r("ia", "Chave de API de IA", GRAVE,
       r"\b(?P<v>sk-(?:ant-|proj-|svcacct-)[A-Za-z0-9_\-]{20,}|gsk_[A-Za-z0-9]{40,}|hf_[A-Za-z0-9]{30,})",
       ["sk-", "gsk_", "hf_"], _REVOGAR),
    _r("stripe", "Chave secreta do Stripe", GRAVE, r"\b(?P<v>[sr]k_live_[A-Za-z0-9]{20,})\b", ["k_live_"], _REVOGAR),
    _r("mercado-pago", "Access token do Mercado Pago", GRAVE,
       r"\b(?P<v>APP_USR-\d{10,}-\d{6}-[a-f0-9]{32}-\d+)\b", ["app_usr-"], _REVOGAR),
    _r("slack", "Token do Slack", GRAVE, r"\b(?P<v>xox[abeoprs]-[A-Za-z0-9\-]{20,})", ["xox"], _REVOGAR),
    _r("webhook", "Webhook do Slack ou Discord", MEDIO,
       r"(?P<v>https://(?:hooks\.slack\.com/services/T\w+/B\w+/\w{20,}|discord(?:app)?\.com/api/webhooks/\d{15,}/[\w\-]{50,}))",
       ["hooks.slack.com", "/api/webhooks/"], "Apague o webhook e crie outro: quem tem a URL posta no canal."),
    _r("telegram", "Token de bot do Telegram", GRAVE, r"\b(?P<v>\d{8,10}:AA[A-Za-z0-9_\-]{33})(?![\w\-])", [":aa"],
       "Use /revoke no BotFather."),
    _r("sendgrid", "Chave do SendGrid", GRAVE, r"\b(?P<v>SG\.[\w\-]{22}\.[\w\-]{43})(?![\w\-])", ["sg."], _REVOGAR),
    _r("azure-storage", "Chave do Azure Storage", GRAVE, r"AccountKey=(?P<v>[A-Za-z0-9+/]{86}==)", ["accountkey="],
       "Gire a chave da conta de armazenamento."),
    _r("jwt", "JWT", MEDIO, r"\b(?P<v>eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{20,})", ["eyj"],
       "Se ainda não expirou, invalide a sessão. Confira os dados dentro dele."),
    _r("url-com-senha", "Senha dentro de URL", GRAVE,
       r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb|redis|amqp|mssql|https?|ftp)(?:\+\w+)?://"
       r"[^\s:/@\"'<>]*:(?P<v>[^\s/@\"'<>]{4,})@", ["://"], "Troque a senha e leia a URL de variável de ambiente.",
       _senha_forte),
    _r("senha-no-codigo", "Senha ou segredo no código", MEDIO,
       r"(?i)(?<![a-z])(?:[a-z0-9_]*[_\-.])?(?:senha|password|passwd|pwd|secret|segredo|api[_\-]?key|"
       r"(?:access|auth|bearer|refresh)[_\-]?token|private[_\-]?key|secret[_\-]?key|client[_\-]?secret)"
       r"[\"']?\s*(?:=|:|=>|:=)\s*[\"'](?P<v>[^\"'\s]{8,200})[\"']",
       ["senha", "password", "passwd", "pwd", "secret", "segredo", "key", "token"],
       "Troque e leia de variável de ambiente ou cofre.", _senha_forte),
    _r("cpf", "CPF", MEDIO, r"(?<![\d.\-/])(?P<v>\d{3}\.\d{3}\.\d{3}-\d{2})(?![\d\-/])", ["-"],
       "Dado pessoal (LGPD). Troque por CPF gerado para teste e avise o encarregado se for real.", cpf_valido, True),
    _r("cpf-sem-pontos", "CPF sem pontuação", MEDIO,
       r"(?i)\bcpf\b[\"']?[^\d\n]{0,12}(?P<v>\d{11})(?!\d)", ["cpf"],
       "Dado pessoal (LGPD). Troque por CPF gerado para teste e avise o encarregado se for real.", cpf_valido, True),
    _r("cnpj", "CNPJ", AVISO,
       r"(?<![\w.\-/])(?P<v>[0-9A-Z]{2}\.[0-9A-Z]{3}\.[0-9A-Z]{3}/[0-9A-Z]{4}-\d{2})(?![\w\-/])", ["/"],
       "CNPJ é público, mas em fixture costuma vir junto de dados de cliente. Confira o arquivo.", cnpj_valido, True),
    _r("cartao", "Número de cartão", GRAVE,
       r"(?<![\w.\-])(?P<v>(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|3[47]\d{2}|6\d{3})(?:[ \-]?\d{4}){2}"
       r"[ \-]?\d{3,4})(?![\w\-]|\.\d)", "23456",
       "Remova já: guardar cartão em claro viola o PCI DSS.", cartao_valido, True),
)
POR_ID = {r.id: r for r in REGRAS}

# Cartões publicados pelas operadoras de pagamento para teste
CARTOES_DE_TESTE = {"4242424242424242", "4111111111111111", "5555555555554444", "378282246310005",
                    "4000056655665556", "5105105105105100", "4012888888881881", "2223003122003222"}
