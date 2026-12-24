"""Validação de CPF, CNPJ (numérico e alfanumérico) e cartão pelos dígitos verificadores."""


def _so_alfanumerico(texto: str) -> str:
    return "".join(c for c in texto.upper() if c.isascii() and c.isalnum())


def _modulo11(valores: list[int], pesos: list[int]) -> int:
    resto = sum(v * p for v, p in zip(valores, pesos, strict=True)) % 11
    return 0 if resto < 2 else 11 - resto


def cpf_valido(texto: str) -> bool:
    n = _so_alfanumerico(texto)
    if len(n) != 11 or not n.isdigit() or len(set(n)) == 1:
        return False
    v = [int(c) for c in n]
    return (_modulo11(v[:9], list(range(10, 1, -1))) == v[9]
            and _modulo11(v[:10], list(range(11, 1, -1))) == v[10])


def cnpj_valido(texto: str) -> bool:
    """Aceita o CNPJ com letras, emitido desde julho de 2026: cada caractere vale ASCII - 48."""
    n = _so_alfanumerico(texto)
    if len(n) != 14 or not n[12:].isdigit() or len(set(n)) == 1:
        return False
    v = [ord(c) - 48 for c in n]
    pesos = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    return _modulo11(v[:12], pesos[1:]) == v[12] and _modulo11(v[:13], pesos) == v[13]


def cartao_valido(texto: str) -> bool:
    n = _so_alfanumerico(texto)
    if not n.isdigit() or not 13 <= len(n) <= 19 or len(set(n)) == 1:
        return False
    soma = 0
    for i, c in enumerate(reversed(n)):
        d = int(c) * (2 if i % 2 else 1)
        soma += d - 9 if d > 9 else d
    return soma % 10 == 0
