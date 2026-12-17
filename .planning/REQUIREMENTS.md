# Requirements: horash 0.4.1-beta

## v1 Requirements

### Triagem

- [x] **TRI-01**: O usuário pode escolher somente local e acompanhar o lote sem enviar hashes.
- [x] **TRI-02**: Detecção, relatório antigo ou evidência insuficiente não dispensam o scan.
- [x] **TRI-03**: O fechamento normal libera os recursos e devolve o controle ao terminal.

### Arquivos e desempenho

- [x] **ARQ-01**: A seleção nativa oferece scan direto sem cópia, com recusa de arquivos alterados.
- [x] **ARQ-02**: Os lotes compartilham limite ajustável de hashes, preservando o resultado e o cancelamento.
- [x] **ARQ-03**: A fila evita dois scans acima de 2000 MiB ao mesmo tempo e admite um menor.

### Distribuição

- [ ] **DIS-01**: Ambiente isolado, atualização reversível do app e dos motores e testes offline.
- [ ] **DIS-02**: Build valida versão e conteúdo, com teste dos dois setups Inno em Windows limpo.
- [ ] **DIS-03**: Release identificável por versão e commit, validada pelos checks de CI.

## Traceability

| Requirement | Phase | Status |
|---|---|---|
| TRI-01, TRI-02, TRI-03 | Phase 1 | Complete |
| ARQ-01, ARQ-02, ARQ-03 | Phase 2 | Complete |
| DIS-01, DIS-02, DIS-03 | Phase 3 | In progress |
