# Arquitetura

[← Funcionalidades](features.md) · [README](../README.md) · [Desenvolvimento →](development.md)

## Visão geral

O horash serve uma interface HTML, CSS e JavaScript a partir de um servidor Python em loopback. O WebView ou navegador guarda a bandeja e a chave da API em memória. O servidor administra as requisições e os motores locais.

```text
web/app.js + hash-worker.js
   │
   ├── Com chave ────────────► API do VirusTotal (SHA-256 e chave)
   │
   └── HTTP em 127.0.0.1 ────► src/server.py
                                 ├── arquivos estáticos, /ping e /health/scan
                                 ├── /vt-scrape → vt_scrape.py → site do VT
                                 ├── /open → vt_incognito.py → navegador
                                 └── POST /scan → scanner.py → ClamAV + YARA
```

**Somente local** desativa as consultas ao VT e as ações de abrir relatórios. O SHA-256 e o processamento dos motores permanecem disponíveis. A interface continua usando o servidor local para o scan.

## Estrutura do repositório

```
horash/
├── horash.bat                  # launcher (python src/main.py)
├── horash.spec                 # build PyInstaller (leve/offline)
├── requirements.txt            # dependências de execução
├── requirements/               # dependências de teste e build
├── src/
│   ├── main.py                 # pywebview + servidor em thread
│   ├── server.py               # HTTP local, validação de origem, upload
│   ├── scanner.py              # ClamAV + YARA e veredito agregado
│   ├── vt_incognito.py         # abre o VT em aba anônima
│   ├── vt_scrape.py            # scrape do VT com Playwright
│   └── version.py              # versão única do app
├── web/
│   ├── index.html              # bandeja, config, modal de ajuda
│   ├── style.css               # tema console P&B
│   ├── app.js                  # estado, hash, VT, scan local
│   ├── hash-pool.js            # fila comum, limite de uma ou duas vagas
│   ├── hash-worker.js          # streaming em Worker e fallback na página
│   └── sha256.min.js           # js-sha256 para streaming
├── tests/                      # unittest, Chromium e scripts PowerShell
├── tools/
│   ├── install.ps1             # instalador via irm
│   ├── uninstall.ps1
│   ├── bootstrap.ps1           # baixa ClamAV + YARA
│   ├── install_clamav.ps1      # ClamAV fixado + checksum
│   ├── install_yara.ps1        # binário + YARA Forge
│   ├── fix_yara.py             # fallback curado
│   ├── horash_setup.iss        # Inno Setup online
│   └── horash_setup_offline.iss # Inno Setup offline
├── scripts/
│   ├── build.bat               # PyInstaller
│   └── build_setup.bat         # Inno Setup (online + offline)
├── docs/
│   ├── usage.md                # instalação, execução, CLI
│   ├── features.md             # escopo, status e limites
│   ├── architecture.md         # este documento
│   ├── development.md          # build, testes e CI
│   ├── security.md             # privacidade e modelo de ameaça
│   ├── reference/
│   │   ├── endpoints.md        # API HTTP local
│   │   └── engines.md          # ClamAV + YARA
│   └── adr/                    # decisões arquiteturais
├── yara/
│   ├── fallback.yar            # 11 regras versionadas
│   └── rules/                  # full.yar/.yarc gerados, ignorados
├── clamav/                     # baixado pelo bootstrap, ignorado
├── assets/                     # logo/favicons do README
└── .github/workflows/
    ├── ci.yml                  # lint, sintaxe, instaladores e testes
    └── release.yml             # tag v* → scripts no Release
```

`build/`, `dist/`, `clamav/` e `yara/rules/*` não são versionados.

## Módulos

### Instalação e início

O instalador de `main` acompanha a branch. O workflow de release grava o commit da tag no script distribuído. O código é preparado em outra pasta, com trava por instalação. O instalador cria `.venv` no caminho final, valida módulos e tenta restaurar os arquivos anteriores em caso de falha na troca. O bootstrap verifica separadamente os motores e os dados locais.

O launcher `horash.bat` prefere `.venv\Scripts\python.exe`. Sem esse ambiente, tenta os comandos `python`, `python3` e `py` com Python 3.11+. Ao terminar, usa `exit /b` sem pausa. O console criado para o atalho fecha e um shell pré-existente recebe o controle de volta.

### `src/main.py`

- Chama `server.create_server()`: tenta a porta preferida 8765 e, se o bind falhar (ocupada ou faixa reservada do Windows), usa a porta 0 (efêmera).
- Sobe `server.ThreadedTCPServer` em uma thread daemon e usa a porta real retornada.
- Espera o servidor aceitar conexão (até 10 s).
- Tenta `pywebview`/WebView2 com janela 1120×760 (mínimo 900×600, texto selecionável).
- Se o pywebview falhar, abre o navegador padrão e mantém o processo vivo.
- Ao fechar a janela ou interromper o servidor da alternativa via navegador, chama `shutdown()`, aguarda os handlers com `server_close()` e encerra o daemon iniciado pelo próprio app com `stop_clamd()`.

### `src/server.py`

- `SimpleHTTPRequestHandler` com `directory=web/`.
- `ThreadingMixIn` para não bloquear o scan.
- `_request_allowed` aplica Host/Origin/Sec-Fetch-Site.
- `do_GET` serve `/ping`, `/health/scan`, `/vt-scrape`, `/open` e estáticos.
- `do_POST` aceita apenas `/scan`, reserva espaço pendente em `%TEMP%` (`507`) e limita a inatividade a 60 s (`408`), limita a 3 scans simultâneos (`503`), grava o corpo em chunks de 4 MiB, detecta truncamento, roda `scan_file` e remove o temporário no `finally`.
- `_send_json` centraliza JSON/UTF-8.
- `end_headers` adiciona CORS local e `no-store`.

### `src/scanner.py`

- Localiza os executáveis por nome e consulta suas versões. No build offline, o banco e as regras ao lado do executável têm prioridade sobre os dados embutidos. A instalação por scripts usa ClamAV 1.5.5 e YARA 4.6.0.
- `scan_with_clamav`: limite de 2000 MiB, tenta `clamd`/`clamdscan` e cai para `clamscan`, timeout de 600 s, parsing de exit code/assinatura.
- `_ensure_clamd` verifica a versão do daemon em `127.0.0.1:33110` e usa `clamav/horash-clamd.conf` para iniciar o processo quando possível. Se o daemon não puder ser validado, o scanner pode recorrer ao `clamscan` compatível.
- `scan_with_yara`: regras `.yar`/`.yarc`, timeout de 300 s (600 s acima de 2000 MiB) com a base compilada, parsing das linhas de match.
- `scan_file`: roda os dois engines em paralelo e agrega `infected`, `signatures`, `complete`, `warnings`, `summary` e os resultados por engine.

### `src/vt_scrape.py`

- Playwright síncrono, Chromium headless.
- Intercepta respostas do site do VT e preserva o resumo, os detalhes e a data disponível da mesma captura, priorizando detecções. Divergências impedem a dispensa do scan.
- Faz fallback de parsing por texto/HTML.
- Detecta Cloudflare/403/429 e retorna `available: false` com `error`.

### `src/vt_incognito.py`

- Normaliza hash/URL.
- Procura Chrome, Edge e Firefox em caminhos/registry/PATH.
- Abre com `--incognito`, `--inprivate` ou `--private-window`.
- Fallback: `webbrowser.open` no navegador padrão.

### `web/app.js`

- `files[]` guarda o arquivo, o hash, os estados do VT e do scan local. `rawFile` permite novas análises manuais. O campo `localOnly` registra a escolha da sessão para cada entrada.
- `computeSha256` usa WebCrypto abaixo de 50 MiB. A partir desse valor, `hashInWorker` executa `streamSha256` com blocos de 4 MiB, com alternativa na própria página.
- `queueVt` serializa as consultas e compartilha solicitações pendentes com mesmo hash e chave. `pendingQueries` evita contar como finalizado um arquivo com consulta pendente.
- `vtReason` e `vtPassedClean` avaliam coerência, detecções, validade da data e cobertura. `applyVtResult` dispensa somente trabalhos automáticos que ainda aguardam vaga.
- `enqueueScans` reúne os candidatos antes de ordenar a fila por prioridade e tamanho. `pumpScanQueue` mantém até dois arquivos ativos e chama `runLocalScan` para o XHR.
- `rowsById` indexa as linhas e `refreshFile` agrupa alterações em `requestAnimationFrame`. O inspector é atualizado para a seleção ativa. A barra do lote mede arquivos finalizados, incluindo limitações e erros.
- A ação **Limpar** interrompe o hash em Worker e cancela consultas pendentes da página. Um scan já no servidor pode continuar. Fechar a página descarta também a chave da API.

## Fluxo de uma consulta

1. A fila compartilhada de hash usa uma ou duas vagas e prioriza os arquivos elegíveis para o scan acima de 650 MiB. A tabela permanece em ordem crescente de tamanho.
2. O hash termina e o próximo arquivo pode iniciar seu cálculo. Arquivos vazios ou acima de 10 GiB pela entrada Web recebem **N/A** local sem upload.
3. Em **Somente local**, todo arquivo elegível entra na fila após o hash. No modo automático, a interface também consulta o VT em qualquer tamanho. Os arquivos prioritários entram na fila local antes da consulta.
4. A API recebe o SHA-256 diretamente da interface com a chave. Sem chave, o navegador chama `GET /vt-scrape` no servidor local. O primeiro bloqueio temporário libera o scan dos arquivos elegíveis pendentes e a fila aguarda o intervalo indicado ou 60 s antes de uma nova tentativa.
5. No modo automático, um arquivo não vazio de até 650 MiB pode dispensar o scan com um relatório coerente de até 30 dias, sem detecção ou conflito, pelo menos 10 análises válidas e cobertura de 80% ou mais. Os [critérios completos](usage.md#2-virustotal-por-hash) valem tanto para o site quanto para a API.
6. Em **Direto do disco**, `src/native_files.py` guarda o caminho escolhido e só entrega à página nome, tamanho e um identificador temporário. Confere a identidade e o digest do arquivo antes de chamar o scanner. Na entrada Web, `POST /scan` recebe os bytes em loopback. O servidor grava um temporário e executa `scanner.scan_file`. ClamAV e YARA trabalham em paralelo dentro dos seus limites.
7. A entrada Web remove o temporário no `finally`. A entrada nativa dispensa o temporário. Ambas compartilham as vagas do servidor. O backend serializa processos YARA acima de 2000 MiB e tenta limitar a memória residente de cada um a 1 GiB no Windows. A interface exibe o relatório do VT e o resultado local separadamente.

## Decisões de design

- **Loopback only e sem persistência**: o servidor não escuta em `0.0.0.0`; nada de banco, `localStorage`, cookies ou arquivos de configuração. Detalhes e consequências na [ADR 0001](adr/0001-loopback-sem-persistencia.md).
- **Cobertura honesta**: falha de engine nunca vira “Limpo”. Detalhes na [ADR 0002](adr/0002-veredito-parcial.md).
- **Hash-only no VT**: o arquivo nunca é enviado; o scrape também consulta por hash.
- **Sem CDN/fontes externas na UI**: o app não depende de rede para renderizar.
- **Versão única**: `src/version.py` alimenta `/ping` e `server_version`; os `.iss` mantêm `MyAppVersion` em sincronia.
- **Windows-first**: caminhos, engines e instaladores são específicos de Windows.

Índice de ADRs: [docs/adr/README.md](adr/README.md).

## Como estender

**Novo endpoint**: adicione o handler em `server.py` dentro de `do_GET`/`do_POST` (a validação de origem já cobre a request), valide a entrada antes de agir e adicione um teste em `tests/test_server.py`.

**Novo engine**: adicione uma função no `scanner.py` retornando `{available, status, infected, reason, signature, time_ms}`, inclua no `scan_file` para `complete`/`warnings` e teste o contrato de cobertura parcial.

**Nova ação na UI**: adicione o botão em `web/index.html`, o handler em `web/app.js` e mantenha o estado em memória (sem persistência).

Veja [desenvolvimento](development.md).
