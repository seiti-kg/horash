# Phase 1 — Triagem e encerramento

Evidência da estabilização registrada em [17/12](../../../docs/mapa-melhorias-2026-12-17.md#acompanhamento-após-a-implementação) e nos testes `test_ui.py`, `test_launcher.py`, `test_server.py` e `test_scanner.py`.

- TRI-01. O fluxo local foi validado com Chromium e com WebView2.
- TRI-02. A validação do VT cobre baixa cobertura, data, divergências e bloqueios com respostas locais.
- TRI-03. O terminal iniciado pelo atalho não requer teclado após o encerramento normal. Scans ativos podem prolongar a limpeza.
