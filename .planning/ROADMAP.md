# Roadmap: horash 0.4.1-beta

## Overview

Consolidar a triagem local e o fluxo de arquivos grandes. Validar a distribuição Windows sem alterar a instalação anterior até passar nos testes.

## Phases

- [x] **Phase 1: Triagem e encerramento** - Validar os fluxos locais e o carregamento dos motores.
- [x] **Phase 2: Análise nativa e desempenho** - Analisar arquivos locais sem upload e limitar uso simultâneo.
- [ ] **Phase 3: Distribuição Windows** - Validar a versão, os instaladores e a publicação.

## Phase Details

### Phase 1: Triagem e encerramento
**Goal**: Evitar falsos resultados de cobertura completa e manter a sessão efêmera.
**Depends on**: Nothing
**Requirements**: TRI-01, TRI-02, TRI-03
**Success Criteria**:
  1. A cobertura do VT e os cenários de bloqueio têm testes no navegador.
  2. Em modo local não há consulta externa.
  3. O processo encerra após a limpeza sem pedir tecla.

### Phase 2: Análise nativa e desempenho
**Goal**: Permitir scan direto e regular a concorrência entre lotes.
**Depends on**: Phase 1
**Requirements**: ARQ-01, ARQ-02, ARQ-03
**Success Criteria**:
  1. Um arquivo alterado é recusado. A seleção direta não faz POST de upload.
  2. Com uma ou duas vagas os hashes conferem com uma implementação independente.
  3. Apenas um scan acima de 2000 MiB por vez na interface. A segunda vaga aceita um menor.

### Phase 3: Distribuição Windows
**Goal**: Preparar uma versão instalável e reproduzível.
**Depends on**: Phase 2
**Requirements**: DIS-01, DIS-02, DIS-03
**Success Criteria**:
  1. As instalações em pasta isolada e a restauração após falha passam.
  2. O EXE inclui a ponte e os scripts. Ambos os instaladores compilam e funcionam em Windows limpo.
  3. CI aprovado e tag correspondendo ao código distribuído.

## Progress

| Phase | Plans Complete | Status | Completed |
|---|---|---|---|
| 1. Triagem e encerramento | — | Complete | 2026-12-17 |
| 2. Análise nativa e desempenho | — | Complete | 2026-12-17 |
| 3. Distribuição Windows | — | In progress | — |
