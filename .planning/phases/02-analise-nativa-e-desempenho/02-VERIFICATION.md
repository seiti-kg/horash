# Phase 2 — Análise nativa e desempenho

- ARQ-01. Exercitar a janela nativa e os testes de arquivo alterado. Conferir que o caminho não é exposto à página. O teste de 10 GiB + 1 byte com arquivo esparso real retornou Parcial, com YARA concluído, ClamAV ignorado por tamanho e upload de 0 ms.
- ARQ-02. Comparar hashes de quatro arquivos de 64 MiB com uma e duas vagas, com `python scripts/benchmark_hash.py`. As medianas iniciais foram de 4,54 s e 2,48 s. O consumo adicional de memória privada passou de 79 MiB para 142 MiB.
- ARQ-03. Exercitar o limite de um YARA grande por vez. Verificar a segunda vaga com um arquivo menor, inclusive depois de limpar.

Com o limite de memória do Windows ativo, a última varredura de 10 GiB + 1 byte completou o YARA em 165,3 s e permaneceu em aproximadamente 1 GiB de memória residente ou menos nas amostras. Os testes de alteração do arquivo e limpeza também passaram na janela WebView2 oculta com seletor simulado.

O [roteiro de aceitação](../../../docs/validacao-0.4.1-beta.md) diferencia os testes automáticos das verificações manuais.
