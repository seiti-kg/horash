<p align="center">
  <img src="assets/logo.png" alt="horash" width="360">
</p>

<p align="center">
  <em>Triagem de arquivos em lote no Windows com SHA-256, ClamAV, YARA e consulta opcional ao VirusTotal por hash.</em>
</p>

## Início rápido

Use Windows 11 x64 e PowerShell 5.1 ou superior. O Windows 10 x64 tem compatibilidade legada. O instalador aceita Python 3.11+ e tenta instalar o 3.14 via WinGet se necessário.

Execute o comando abaixo no PowerShell para instalar o código de `main`. É preciso acesso à internet.

```ps1
irm https://raw.githubusercontent.com/seiti-kg/horash/main/tools/install.ps1 | iex
```

Abra o atalho ou execute `horash` em um terminal novo. Por padrão, o aplicativo consulta o SHA-256 no VirusTotal. **Para manter também o hash na máquina, marque Somente local antes de adicionar arquivos.** Arraste os arquivos, use **Selecionar** ou pressione Ctrl+V. A barra de progresso conta arquivos finalizados.

Na janela nativa, **Direto do disco** permite analisar arquivos locais sem cópia temporária, inclusive acima de 10 GiB. Em **Config → Hash local**, escolha um ou dois arquivos simultâneos.

Ao fechar a janela nativa, o horash termina sem pedir uma tecla. O console aberto pelo atalho fecha junto após a limpeza. Um terminal que já estava aberto volta ao prompt.

Consulte o [guia de uso](docs/usage.md) para instalar uma versão específica, conferir os motores ou resolver problemas.

## Documentação

### Começando
- [Uso](docs/usage.md) — instalação, execução, CLI e automação.

### Referência
- [Funcionalidades](docs/features.md) — escopo atual, status e limitações.
- [Endpoints HTTP](docs/reference/endpoints.md) — API local e schemas de resposta.
- [ClamAV + YARA](docs/reference/engines.md) — engines, regras e contrato de veredito.
- [Segurança e privacidade](docs/security.md) — modelo de ameaça e fluxo de dados.

### Projeto
- [Mudanças e testes manuais da versão 0.4.1-beta](docs/validacao-0.4.1-beta.md)
- [Arquitetura](docs/architecture.md) — componentes e fluxos.
- [Histórico de mudanças](CHANGELOG.md)
- [Desenvolvimento](docs/development.md) — build, testes, lint e CI.
- [ADRs](docs/adr/README.md) — decisões arquiteturais.

## Licença

MIT — veja [LICENSE](LICENSE).
