# Histórico de mudanças

## [0.4.1-beta](https://github.com/seiti-kg/horash/releases/tag/v0.4.1-beta)

### 17/12/2026

- Seleção direta na janela nativa, com conferência de conteúdo e suporte a arquivos acima de 10 GiB.
- Fila única de hash com uma ou duas vagas, limpeza entre lotes e teste de desempenho reproduzível.
- Limite de um YARA acima de 2000 MiB por vez, com ajuste de memória residente no Windows.
- Agendamento opcional de assinaturas e pacote de release com verificação de versão e SHA-256.
- Roteiro de [testes manuais](docs/validacao-0.4.1-beta.md) e planejamento GSD local.
- Fechar a janela encerra o launcher sem pedir uma tecla. O shell que o usuário já tinha aberto recebe o controle de volta.
- Novo modo somente local, progresso do lote, fila manual ordenada antes de abrir vagas e atualizações por linha.
- A dispensa automática exige relatório de até 30 dias, pelo menos dez análises válidas e cobertura mínima de 80%. Durante bloqueios do VT, a fila local pode continuar.
- ClamAV 1.5.5 e YARA 4.6.0, com validação de pacotes, versões e regras. O scanner verifica o daemon antes do uso.
- A instalação prepara um ambiente Python isolado. O CI testa Python 3.11 e 3.14 e o workflow de release fixa a revisão dos novos instaladores publicados.

### 16/12/2026

- Restaurado o envio de arquivos ao scanner local pela interface. Pedidos manuais permanecem na fila e resultados atrasados do VirusTotal não repetem scans automáticos.
- O resumo original do VirusTotal é preservado. Divergências ou ausência de análises válidas exigem verificação local dentro do limite de tamanho.
- Consultas por hash usam fila compartilhada com nova tentativa limitada. O hash em streaming usa Web Worker quando disponível.
- O servidor controla espaço reservado, encerra uploads inativos e aguarda a limpeza dos temporários ao fechar normalmente.
- Corrigidas a descoberta de motores, a seleção de bases no build offline, a execução do fallback Python do YARA e a identificação de falhas na instalação.
- Adicionados testes locais de interface, scraper e instaladores, além de verificações de lint e sintaxe no CI.

Veja a [auditoria de estabilização](docs/auditoria-2026-12-16.md) para o escopo de validação e as pendências.
