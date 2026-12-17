# horash

## What This Is

Aplicação Windows para triagem em lote com SHA-256, consulta opcional ao VirusTotal por hash e análise local com ClamAV e YARA. A janela nativa e o navegador compartilham a interface. O conteúdo do arquivo permanece no computador.

## Core Value

Entregar um veredito que diferencie detecção, cobertura parcial e análise completa, com privacidade e custo de processamento visíveis.

## Requirements

### Validated

- [x] Hash em streaming, fila de consultas serial e verificação dos detalhes do VT.
- [x] Dois motores locais com cobertura parcial explícita e limpeza dos arquivos temporários.
- [x] Execução por atalho e saída da janela sem aguardar uma tecla.

### Active

- [x] Integrar seleção nativa e concorrência de hashes com testes manuais e automatizados.
- [ ] Verificar a distribuição reproduzível da versão 0.4.1-beta antes da publicação.

### Out of Scope

- Upload de arquivos ao VirusTotal, persistência de chave ou histórico de nomes e vereditos.
- Acesso a caminhos livres pela API HTTP ou alteração global dos agentes de desenvolvimento.

## Context

Base inicial em `8338c92`. O levantamento, incluindo o diagnóstico anterior ao desenvolvimento, está em [mapa de melhorias](../docs/mapa-melhorias-2026-12-17.md). O [roteiro manual](../docs/validacao-0.4.1-beta.md) é a referência para aceitação.

## Constraints

- Windows x64, loopback, interface simples sem framework e dados transitórios.
- O limite HTTP permanece em 10 GiB. A seleção nativa usa identificadores temporários da janela.
- Motores indisponíveis, limites e erros precisam aparecer no resultado.

## Key Decisions

| Decision | Rationale | Outcome |
|---|---|---|
| Usar uma fila de hash para todos os lotes | Evitar multiplicar consumo em seleções simultâneas | Uma ou duas vagas por sessão |
| Conferir o conteúdo antes do scan direto | Um arquivo pode mudar durante a fila | Segunda leitura sob bloqueio de escrita |
| Preservar a instalação PowerShell | O setup local pode coexistir com o aplicativo atual | Destinos distintos |
