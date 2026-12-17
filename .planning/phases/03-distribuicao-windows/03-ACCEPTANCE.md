# Phase 3 — Distribuição Windows

- DIS-01. Executar a instalação em pasta separada e os testes PowerShell. Conferir a versão dos motores e a restauração do ambiente em falha.
- DIS-02. Compilar o PyInstaller e os dois instaladores com Inno Setup. Instalar e desinstalar em máquina limpa. Confirmar que arquivos pessoais sobrevivem e verificar o funcionamento sem cache de Chromium.
- DIS-03. Antes de publicar, verificar que a tag corresponde à versão e que o pacote reproduz o commit. Conferir a rejeição de ZIP alterado. Após autorização, conferir a execução do CI e os ativos da prerelease.

Os testes simulados do instalador não cobrem a instalação do setup Inno em máquina limpa.
