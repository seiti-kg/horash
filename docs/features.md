# Funcionalidades e limites

[← Uso](usage.md) · [README](../README.md) · [Arquitetura →](architecture.md)

## Escopo atual

O horash faz triagem local de arquivos em lote no Windows:

- **Hash SHA-256 local** — `WebCrypto` abaixo de 50 MiB; `js-sha256` em streaming de 4 MiB acima disso. O arquivo não é enviado ao VT.
- **Consulta ao VirusTotal por hash** — automática em qualquer tamanho, porque o app envia apenas o hash. Com API key usa a API oficial e mostra `X / N` + logs por engine; sem key usa Playwright no site do VT.
- **Logs por engine** — lista todos os motivos de detecção disponíveis. Se o resumo do VT divergir dos detalhes por engine, a UI mostra um aviso em vez de esconder a diferença.
- **Scan local** — ClamAV + YARA via `POST /scan`, com veredito explícito **Limpo**, **Infectado** ou **Parcial**. Os engines rodam em paralelo; um `clamd` local reutiliza o banco entre arquivos (a primeira chamada carrega as assinaturas). O lote de scan local usa **até 2 arquivos concorrentes**. Só entra na fila o que o VT não validou como limpo ou o que passa de 650 MiB (limite de upload do VT); os acima de 650 MiB furam a fila e rodam antes dos demais, sem esperar a consulta ao VT, e o resto roda do menor para o maior.
- **Bandeja em lote** — arrastar/soltar, Ctrl+V, ações em lote (copiar hashes, abrir VT, API VT, scan local).
- **UI nativa** — pywebview/WebView2, com fallback para o navegador; tabela compacta e painel de detalhes do arquivo selecionado.
- **Instalação sem `.exe`** — `install.ps1` baixa o código de `main`, instala dependências, Python (se faltar), Chromium, ClamAV e YARA.
- **Servidor loopback-only** — `127.0.0.1` (porta preferida 8765, com fallback efêmero), sem persistência e sem telemetria.

Detalhes de operação: [uso](usage.md). Catálogo HTTP: [reference/endpoints.md](reference/endpoints.md). Engines: [reference/engines.md](reference/engines.md).

## Status atual

| Item | Estado |
|---|---|
| Versão em `main` | `0.4.0-beta` (`src/version.py`). |
| Última tag publicada | `v0.4.0-beta` (`f70e190`). O código de `main` está à frente dessa tag. |
| Plataforma | Windows 10/11 x64. |
| Distribuição | `install.ps1` via `irm`; as releases publicam apenas os scripts `.ps1`, não binários. |
| Instaladores `.exe` | Existem no repositório, mas são artefatos de build local; não são publicados nas releases. |
| Testes | `unittest` da stdlib; 54 testes no estado atual, com engines mockados. |
| Maturidade | Beta; sem assinatura de código e sem canal stable/beta separado. |

Atualize esta seção ao taguear uma release.

## Limitações conhecidas

### Limites numéricos

| Item | Limite | Efeito |
|---|---|---|
| Consulta ao VirusTotal | Sem limite de tamanho | O app envia apenas o hash; o tamanho do arquivo não importa. |
| ClamAV | 2000 MiB (~2,1 GB) | Acima disso o ClamAV é ignorado; o YARA ainda roda e o resultado fica **Parcial**. |
| Upload para `/scan` | 10 GiB | Acima disso o app não envia para o scan local; restam hash + VT. |
| Hash em memória | 50 MiB | Abaixo disso usa `WebCrypto` com o arquivo inteiro; acima, streaming de 4 MiB. |
| Timeout do ClamAV | 600 s | Vira `error` e o resultado fica parcial. |
| Timeout do YARA | 300 s | Vira `error` e o resultado fica parcial. |
| Scrape do VT | ~25 s por arquivo | Pode falhar por Cloudflare, rate limit ou mudança no DOM. |
| API pública do VT | ~4 req/min | O lote espera ~16 s entre consultas. |
| Upload do VT (site) | 650 MiB | Não se aplica: o horash nunca envia o arquivo, só consulta por hash. |

`MiB` = 1024² bytes. A UI às vezes rotula como “MB/GB”.

### Limites de cobertura

- **VirusTotal por hash só encontra arquivos já vistos pelo VT.** Arquivo novo retorna 404; o horash então cai no scan local. Ele não faz upload para o VT.
- **ClamAV + YARA não são um sandbox.** Não desempacotam, não emulam, não executam o arquivo e não detectam comportamento em tempo real.
- **YARA é assinatura estática.** O pacote `full` cobre mais famílias e aumenta falsos positivos. Um match é suspeita, não veredito.
- **Banco do ClamAV pode estar velho.** O `freshclam` só roda no bootstrap/instalação ou quando você executa manualmente; o app não agenda atualização.
- **YARA sem `.yarc` fica mais lento.** O `.yarc` é usado quando existe e é mais novo que o `.yar`.
- **Scrape sem API key é frágil.** Cloudflare, rate limit, layout do site e rede podem derrubar a consulta. Use API key para resultado confiável.
- **Um engine só nunca dá “Limpo”.** Se ClamAV ou YARA estiver indisponível, o resultado é **Parcial**.
- **Arquivos acima de 10 GiB não têm scan local.** O app calcula o hash e consulta o VT; se o VT não conhecer o arquivo, não há scan local. Para análise local, use uma ferramenta externa/CLI com o caminho do arquivo.
- **Arquivos muito grandes dependem de espaço em `%TEMP%`.** O `/scan` grava uma cópia temporária do tamanho do arquivo até 10 GiB.
- **O VirusTotal é sequencial** (rate limit/Playwright), mas o hash do próximo arquivo roda durante a consulta; só o scan local usa até 2 arquivos em paralelo. Vários arquivos grandes ainda podem levar minutos, e o progresso é por arquivo.
- **A primeira verificação do ClamAV carrega o banco** (~10–20 s) para o `clamd`. As seguintes reutilizam o banco; um arquivo individual muito grande ainda pode dominar o tempo.
- **Não há cancelamento de scan em andamento.** Fechar o app/aba interrompe a UI, não necessariamente o subprocesso do engine.

### Limites de plataforma e sessão

- **Windows 10/11 x64.** Servidor, engines e instaladores são específicos de Windows.
- **Porta preferida 8765.** Se estiver ocupada ou reservada pelo Windows, o app usa uma porta efêmera; a UI usa URLs relativas e continua funcionando.
- **Sem persistência.** Bandeja e API key vivem na memória e são limpas em `beforeunload`. Recarregar/fechar a página perde o estado e exige reselecionar os arquivos para o scan local.
- **O servidor não tem autenticação.** Qualquer processo local pode chamar a porta loopback ativa. A validação de `Host`/`Origin`/`Sec-Fetch-Site` protege contra páginas web, não contra código local malicioso.
- **O `clamd` local escuta em `127.0.0.1:33110`** enquanto o app está aberto e também não tem autenticação. `HORASH_CLAMD=0` desativa o daemon e usa `clamscan`.
- **Temporário não é apagado com segurança.** O `finally` remove o arquivo, mas uma queda do processo pode deixá-lo em `%TEMP%`, e o conteúdo pode ser recuperável no disco.
- **Sem assinatura de código.** O `.exe` do PyInstaller pode gerar falso positivo; prefira `install.ps1`/`horash.bat`.
- **Sem atualização automática do app.** Rodar o instalador de novo baixa o `main`; não há canal stable/beta separado.

### Lacunas técnicas conhecidas

- **Fallback `yara-python` não é detectado pelo scanner.** Se nenhum binário oficial do YARA baixar, o instalador grava `yara64.bat`, mas `find_yara()` procura `yara64.exe`, `yara.exe` ou `yara`; o engine pode aparecer indisponível.
- **Parsing do scrape não tem teste do DOM/Playwright.** A suíte cobre a reconciliação de `stats`/`results` e a validação de hash, mas não a extração real da página do VT.
- **Sem testes automatizados de UI/navegador.**
- **Sem lint configurado.** O CI roda `compileall` + `unittest`; veja [desenvolvimento](development.md#lint).

## O que o horash não faz

- Não envia o arquivo para o VirusTotal.
- Não instala driver, serviço ou proteção em tempo real.
- Não bloqueia execução nem quarentena arquivos.
- Não limpa o arquivo original; o scan é somente leitura.
- Não funciona em Linux/macOS.
- Não tem telemetria.

## Roadmap e pendências

Não há roadmap público versionado. As pendências técnicas registradas são:

- criar a tag/release `v0.4.0-beta` (o código já está em `0.4.0-beta`);
- corrigir a detecção do fallback `yara-python` no `find_yara()`;
- adicionar testes do parser do `vt_scrape` e da UI;
- decidir sobre assinatura de código dos binários locais.

Essas pendências não são compromisso de prazo. Limitações de operação e escopo estão acima; comportamento atual está em [uso](usage.md).
