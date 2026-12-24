# vazou

[![CI](https://github.com/joao-guilherm-dev/vazou/actions/workflows/ci.yml/badge.svg)](https://github.com/joao-guilherm-dev/vazou/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependências](https://img.shields.io/badge/depend%C3%AAncias-zero-1f7a54)
![License](https://img.shields.io/badge/license-MIT-green)

**Acha chaves, senhas e dados pessoais brasileiros no código e em todo o histórico do Git.** Roda no terminal, no pre-commit e no GitHub Actions.

> *EN: Secret scanner for code and git history, with Brazilian PII detection (CPF, CNPJ, including the new alphanumeric CNPJ), SARIF output and a GitHub Action. Zero dependencies.*

![Varredura da pasta não acha nada; a do histórico acha três](docs/historico.png)

## Por que existe

Quem commita uma chave costuma apagar a linha e commitar de novo. A chave continua no histórico, e qualquer clone leva junto. O mesmo vale para o `clientes.sql` de teste com CPF de gente de verdade, que além de incidente de segurança é problema de LGPD.

O `vazou` procura as duas coisas e fala português.

## Uso

```bash
pip install git+https://github.com/joao-guilherm-dev/vazou

vazou                  # pasta atual
vazou --historico      # todos os commits de todas as branches
vazou --staged         # só o que vai entrar no próximo commit
vazou --so-lgpd        # só dados pessoais e financeiros
vazou --formato sarif --saida vazou.sarif
```

Códigos de saída: `0` limpo, `1` há achados, `2` erro.

### GitHub Actions

```yaml
jobs:
  vazou:
    runs-on: ubuntu-latest
    permissions: { contents: read, security-events: write }
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }      # sem isso o histórico vem cortado
      - uses: joao-guilherm-dev/vazou@main
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with: { sarif_file: vazou.sarif }
```

Os achados aparecem na aba **Security** do repositório.

### pre-commit

```yaml
repos:
  - repo: https://github.com/joao-guilherm-dev/vazou
    rev: main
    hooks: [{ id: vazou }]
```

## O que ele acha

| Grupo | Regras |
|---|---|
| Nuvem e plataformas | AWS, Azure Storage, Google, GitHub, GitLab, SendGrid |
| Pagamento | Stripe, Mercado Pago, número de cartão (Luhn) |
| Mensageria | Slack, Discord, Telegram |
| IA | Anthropic, OpenAI, Groq, Hugging Face |
| Genéricos | chave privada, JWT, senha dentro de URL, `senha = "..."` |
| Dados brasileiros | CPF e CNPJ, validados pelo dígito verificador |

**CNPJ com letras.** Desde julho de 2026 a Receita emite CNPJ alfanumérico. O `vazou` valida os dois formatos, e o teste usa o exemplo oficial, `12.ABC.345/01DE-35`.

## Como evita alarme falso

- CPF, CNPJ e cartão só contam se o dígito verificador bater.
- Senha genérica precisa ter entropia e mistura de caracteres; `changeme`, `${VAR}` e `os.environ[...]` não contam.
- Senha em pasta de teste ou documentação aparece como gravidade baixa.
- Cartões de teste publicados pelas operadoras são ignorados.

Sobrou algum? `# vazou:ignorar` na linha, um glob no `.vazouignore`, ou `vazou --criar-baseline` para aceitar o passado e barrar só o que for novo. A baseline guarda hashes, nunca o valor.

**O segredo nunca é impresso inteiro**, em nenhum formato: log de CI público também é vazamento. Um teste cobre isso regra por regra.

## Teste em repositórios reais

Rodei nos meus 38 repositórios públicos de código (159 commits, todas as branches): cerca de 11 segundos no total e 1 achado de gravidade média ou alta, uma chave web do Firebase. Esse tipo de chave é público por design; o que protege os dados são as regras do Firestore.

## Limites

- Não testa se a chave ainda funciona.
- Conteúdo criado dentro de um commit de merge (resolução de conflito) não é lido.
- Arquivos acima de 2 MB e linhas acima de 5.000 caracteres são pulados na varredura.
- Achou algo? **Revogue primeiro.** Reescrever o histórico depois não desfaz os clones.

## Desenvolvimento

```bash
pip install -e ".[dev]"
pytest && ruff check .
```

189 testes. Os segredos de exemplo são montados em tempo de execução, então o repositório passa no próprio `vazou`, que roda no CI a cada push.

## Autor

**João Guilherme**, sysadmin Windows em São Luís/MA, com foco em automação, segurança e dados.

Licença [MIT](LICENSE).
