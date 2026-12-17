# Uso

[← README](../README.md) · [Funcionalidades →](features.md) · [Endpoints](reference/endpoints.md)

O instalador coloca o horash em `%LOCALAPPDATA%\horash` com um ambiente Python próprio. O atalho e o comando `horash` usam a mesma instalação.

## Requisitos

- Windows 11 x64 como plataforma principal. Windows 10 x64 é legado e a consulta via Playwright pode ter limitações.
- PowerShell 5.1+ e Python 3.11+. Se faltar Python compatível, o instalador tenta instalar o Python 3.14 via WinGet.
- Internet para instalar o app, as dependências, o Chromium e os motores com seus bancos e regras. Com os componentes locais prontos, **Somente local** funciona sem consulta externa.
- Espaço para o app, o ambiente Python, o navegador, os motores e os arquivos temporários. Ao atualizar, reserve espaço também para a versão anterior. Um scan local pode ocupar em `%TEMP%` o tamanho integral de cada arquivo em processamento.

## Instalação rápida

O script abaixo acompanha `main`. Execute em um PowerShell com acesso à internet.

```ps1
irm https://raw.githubusercontent.com/seiti-kg/horash/main/tools/install.ps1 | iex
```

Para instalar uma versão específica, use o `install.ps1` anexado a uma [release](https://github.com/seiti-kg/horash/releases) gerada pelo novo fluxo. O workflow fixa o commit, a tag e o SHA-256 do anexo `horash.zip`. O instalador verifica o pacote antes da extração. O script antigo da `v0.4.0-beta` ainda busca `main`.

Depois, use o atalho da área de trabalho ou do menu Iniciar. O comando `horash` fica disponível no PATH de um terminal novo.

## O que o instalador faz

1. Procura Python 3.11+ em `python`, `python3` e `py`. Se preciso, tenta instalar o 3.14 via WinGet. Se essa etapa falhar, instale o Python e execute novamente o instalador.
2. Baixa e extrai a revisão indicada no script. Prepara os arquivos em uma pasta temporária da instalação e cria `.venv` no destino definitivo, guardando o ambiente anterior durante a troca.
3. Instala as dependências em `.venv`, tenta instalar Chromium e valida os módulos do app antes de substituir o código. Uma falha na preparação ou troca aciona a restauração dos arquivos anteriores.
4. Executa `tools/bootstrap.ps1 -only-missing` para verificar os componentes e atualizar motores ausentes ou antigos. As versões de referência são ClamAV 1.5.5 e YARA 4.6.0. Os instaladores conferem o SHA-256 dos respectivos pacotes x64.
5. Cria os atalhos e adiciona `%LOCALAPPDATA%\horash\bin` ao PATH do usuário. Se houver aviso de instalação parcial, confira Chromium e o estado dos motores na aba **Config**.

## Executar

```ps1
horash                  # instalação via install.ps1 em terminal novo
.\horash.bat            # na pasta do aplicativo ou do repositório
python src/main.py      # no ambiente de desenvolvimento
python src/server.py    # somente servidor, na URL impressa no console
```

O servidor usa apenas loopback, de preferência na porta **8765**. Se a porta estiver ocupada ou reservada, o sistema escolhe outra. A janela nativa abre a URL correta.

**Ao fechar a janela nativa**, o servidor termina as requisições em andamento, limpa os temporários e encerra o daemon que iniciou. Isso pode levar algum tempo se houver um scan ativo. O `horash.bat` sai sem pedir uma tecla. O console aberto para o atalho fecha, enquanto um terminal pré-existente volta ao prompt.

Se a janela nativa falhar e o app abrir no navegador, feche o servidor com **Ctrl+C** no terminal. Fechar só a aba do navegador limpa a sessão da página e deixa o servidor ativo.

## Bandeja

1. Escolha a forma de consulta **antes** de adicionar arquivos. Em **Somente local**, o hash fica no dispositivo e os controles do VirusTotal são desativados. No modo padrão, o horash consulta o hash no VT.
2. Arraste arquivos, clique em **Selecionar**, use **Ctrl+V** ou clique em **Direto do disco** na janela nativa. A tabela aparece em ordem crescente de tamanho. A barra de progresso conta arquivos finalizados, inclusive erros e casos sem suporte, sem estimar tempo restante.
3. Selecione uma linha para conferir SHA-256, resultados por motor, cobertura do VT e motivo de um scan pendente. A aba **Config** mostra opções de consulta e saúde dos motores. O botão **?** abre a ajuda.
4. **Limpar** descarta a lista e a fila pendente. Um scan que já chegou ao servidor pode terminar em segundo plano. Para arquivos acima de 2000 MiB selecionados diretamente, a limpeza também solicita a interrupção do YARA. Recarregar ou fechar a página limpa também a chave da API.

Se ativar **Somente local** durante o lote, o horash cancela consultas pendentes na interface e libera o scan dos arquivos elegíveis. Uma requisição já enviada pode ter chegado ao VT ou ao servidor local. Desmarcar a opção não consulta retroativamente os arquivos processados em modo local.

## 1. Hash local

Em **Config → Hash local**, escolha um ou dois arquivos simultâneos. A fila é compartilhada entre lotes da sessão. Uma vaga é o padrão. A segunda pode acelerar lotes em SSD, com maior consumo de memória.

O seletor **Direto do disco** usa o SHA-256 do Python em blocos. Para as demais entradas, abaixo de **50 MiB**, o horash usa WebCrypto com o arquivo inteiro em memória. A partir de **50 MiB**, calcula o SHA-256 em blocos de **4 MiB** com `js-sha256` em Web Worker. Caso o Worker falhe, a página processa os blocos. O progresso aparece na coluna SHA-256.

## 2. VirusTotal por hash

| Modo | Fluxo |
|---|---|
| Somente local | Nenhuma consulta ao VT. Os arquivos elegíveis seguem diretamente para o scan local. |
| Automático com chave | A página acessa a API do VirusTotal diretamente, enviando o hash e a chave. |
| Automático sem chave | O servidor local consulta o hash no site do VirusTotal via Playwright e Chromium. Bloqueios ou mudanças no site podem interromper essa consulta. |

Digite a chave em **Config → VirusTotal API**. Ela fica em memória até o encerramento da sessão e não passa pelo servidor local. O horash nunca envia os bytes do arquivo ao VirusTotal.

As consultas manuais e automáticas compartilham uma fila. Consultas pendentes para o mesmo hash e chave podem compartilhar a resposta. Há pelo menos 16 s entre inícios de consultas pela API. A [API pública](https://docs.virustotal.com/reference/public-vs-premium-api) prevê 4 consultas por minuto e 500 por dia. O intervalo não controla o consumo diário da chave em outros aplicativos.

Um bloqueio temporário libera o scan local dos arquivos elegíveis que ainda aguardam o VT. A fila aguarda o intervalo indicado pelo serviço ou 60 s na ausência dessa informação e tenta uma vez mais. Quando não há relatório, a interface sinaliza a falha e permite análise local dentro dos limites de tamanho.

O painel mostra a origem, a data disponível, a proporção de motores com análise válida e as detecções. O horash marca **VT usado** quando todos os critérios abaixo são atendidos.

- Arquivo não vazio de até **650 MiB**.
- Relatório com data conhecida dos últimos **30 dias**, sem data futura.
- Ao menos **10** resultados `undetected` ou `harmless`, cobrindo **80% ou mais** do total de motores listados.
- Nenhuma detecção maliciosa ou suspeita, categorias conhecidas, capturas sem conflito e contagens iguais no resumo e nos detalhes.

Esses limites são critérios do horash. Um resultado **Inconclusivo** exige scan local quando possível. A ação **VT anônimo** tenta abrir o relatório em janela privada de um navegador compatível. O navegador padrão pode ser usado sem modo privado se a abertura privada falhar.

## 3. Scan local

O horash analisa arquivos não vazios (até **10 GiB** por upload e sem esse teto em **Direto do disco**) quando o modo **Somente local** está ativo, quando o VT não atende aos critérios de dispensa ou quando você solicita **Scan local**. Um pedido manual inclui os arquivos com hash já dispensados pelo VT. Uma resposta posterior do VT pode remover apenas um pedido automático que ainda espera vaga.

Arquivos com **mais de 650 MiB** e scan disponível têm prioridade para o hash e para o scan. Eles entram na fila local logo após o hash, sem aguardar o VT. Dentro de cada grupo, o menor arquivo vem primeiro. Outros scans já iniciados continuam. No lote manual, todos os candidatos entram na fila antes da escolha das próximas duas vagas.

Um arquivo vazio recebe SHA-256 e exibe **N/A** no scan local. Acima de 10 GiB, a interface mostra **N/A** se a entrada precisar de upload. Nos dois casos, a consulta por hash permanece disponível no modo automático.

O navegador envia os bytes para `POST /scan` no mesmo servidor que serve a UI; o servidor grava um temporário, roda **ClamAV + YARA** e apaga o temporário ao final. O arquivo não sai da máquina. Os dois engines rodam em paralelo; o ClamAV usa um `clamd` local, então a primeira verificação carrega o banco e as seguintes são mais rápidas.

Em lote, o scan local mantém **até 2 arquivos concorrentes**. Acima de 2000 MiB, o horash executa um YARA por vez e reserva a segunda vaga para arquivos menores. Arquivos aguardando aparecem como **na fila** no painel e na tabela. O servidor aceita no máximo **3** `/scan` simultâneos (os demais recebem `503`) e recusa upload se não houver espaço em `%TEMP%` (`507`). O VirusTotal continua sequencial (rate limit), mas o hash do próximo arquivo roda durante a consulta.

| Resultado | Significado |
|---|---|
| ✓ Limpo | ClamAV e YARA concluíram e nenhum detectou. |
| ⛔ Infectado | Pelo menos um engine detectou. Se o outro engine falhou, aparece “(parcial)”. |
| ⚠️ Parcial | Um engine foi ignorado, não estava instalado, deu erro ou estourou o timeout. A lista de avisos mostra qual. |
| ⚠️ Erro | Nenhum engine concluiu, ou o servidor local está desligado. A UI mostra a mensagem no lugar do veredito. |

Limites dos engines:

- ClamAV cobre até **2000 MiB (~2,1 GB)**. Acima disso ele é ignorado e o resultado fica parcial; o YARA ainda roda.
- O ClamAV tem 600 s para concluir. O YARA com a base compilada tem 300 s ou 600 s para arquivos acima de 2000 MiB.
- Se o ClamAV não estiver instalado e o YARA estiver, o resultado ainda é **parcial**, nunca “Limpo” silencioso.

A bandeja e a aba **Config** mostram o estado e as versões disponíveis dos motores (`/health/scan`). Um alerta de ClamAV desatualizado exige atualização do executável. A data de modificação local de `daily` é uma informação separada sobre o banco. O servidor é verificado a cada 5 s e os engines a cada 7 s.

### Arquivos acima de 10 GiB

Na janela nativa, clique em **Direto do disco** e escolha arquivos regulares de uma unidade local. O horash verifica o conteúdo uma segunda vez antes de analisar e mantém a leitura protegida contra gravações durante o scan. Se o arquivo mudar, selecione-o novamente. O hash continua sujeito ao modo de consulta escolhido.

No navegador, ao arrastar, colar ou usar **Selecionar**, a interface exibe **N/A** e evita o upload acima desse limite. Se um cliente HTTP enviar mais de 10 GiB, o servidor responde `413`.

Para analisar por caminho na instalação via PowerShell, use o comando abaixo.

```ps1
$root = "$env:LOCALAPPDATA\horash"
& "$root\.venv\Scripts\python.exe" "$root\src\scanner.py" "D:\caminho\arquivo-grande.bin"
```

Nesse modo o ClamAV continua limitado a 2000 MiB (é ignorado acima disso) e o YARA roda no caminho diretamente, com até 600 s para arquivos desse porte. O resultado tende a ser **Parcial**. Outra opção é uma ferramenta externa de AV/EDR que aceite o arquivo por caminho.

## Ações em lote

| Botão | Efeito |
|---|---|
| Copiar hashes | Copia todos os hashes no formato `nome  hash`. |
| Abrir VT | Solicita abertura dos relatórios em sequência, preferindo o modo privado. Desativado em **Somente local**. |
| API VT | Consulta os hashes pela API. Desativado em **Somente local**. |
| Scan local | Enfileira arquivos elegíveis que já têm hash, com até dois scans ativos. |
| Limpar | Esvazia a bandeja. |

## Config

- **VirusTotal API**: campo de key (não persistido), status do servidor e limite de 4 req/min.
- **Scan Local**: saúde de ClamAV/YARA e caminho do banco do ClamAV. Comandos para instalar engines e atualizar o banco.
- **Privacidade & limites**: resumo do fluxo e dos limites.

## Automação e CLI

Os exemplos com `python src/...` partem da raiz do repositório. Na instalação por PowerShell, use `%LOCALAPPDATA%\horash` como diretório e substitua `python` por `.venv\Scripts\python.exe`.

### Servidor HTTP

Com `python src/server.py` (ou o app) rodando, use os endpoints locais. Catálogo completo em [reference/endpoints.md](reference/endpoints.md).

```ps1
curl.exe http://127.0.0.1:8765/ping
curl.exe http://127.0.0.1:8765/health/scan

curl.exe -X POST `
  -H "X-Filename: sample.bin" `
  --data-binary "@sample.bin" `
  http://127.0.0.1:8765/scan

# Se o console mostrar outra porta, troque 8765 por ela.
```

### `src/scanner.py`

Roda ClamAV + YARA em um arquivo e imprime o JSON agregado:

```ps1
python src/scanner.py
python src/scanner.py caminho\do\arquivo.bin
```

Sem argumento, imprime os caminhos encontrados pelos engines. Não define código de saída explícito: retorna `0` no caminho normal e `1` em exceção não tratada.

### `src/vt_incognito.py`

Abre um hash SHA-256 ou URL do VirusTotal em aba anônima:

```ps1
python src/vt_incognito.py e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
python src/vt_incognito.py https://www.virustotal.com/gui/file/<sha256>
```

Códigos de saída:

| Código | Significado |
|---|---|
| `0` | Navegador aberto (anônimo ou fallback). |
| `1` | Uso incorreto, hash/URL inválido ou exceção não tratada. |
| `2` | Nenhum navegador conseguiu abrir a URL. |

### Códigos de saída dos executáveis

| Comando | Código | Quando |
|---|---|---|
| `python src/main.py` | `0` | Janela fechada. |
| `python src/main.py` | `1` | O servidor não subiu dentro de 10 s ou não conseguiu abrir socket. |
| `python src/server.py` | — | Processo de longa duração; `Ctrl+C` encerra. |
| `horash.bat` | `0` | Aplicativo encerrado normalmente. |
| `horash.bat` | `1` | Nenhum Python compatível encontrado ou app encerrado com erro de código 1. |

## Atualizar

Feche o horash e execute novamente o instalador do [canal escolhido](#instalação-rápida). A atualização do aplicativo verifica motores ausentes ou antigos. Os bancos e regras existentes podem ser reutilizados. Para trabalhar com a versão nova, abra novamente o horash e confira os motores na aba **Config**.

Para atualizar as assinaturas do ClamAV:

```ps1
$root = "$env:LOCALAPPDATA\horash"
& "$root\clamav\freshclam.exe" --datadir="$root\clamav\db"
```

Para atualizar as regras do YARA:

```ps1
powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\horash\tools\install_yara.ps1" -Package full
```

`-Package` aceita `core`, `extended` ou `full`.

### Agendamento opcional do FreshClam

O instalador deixa o agendamento desativado. A prévia mostra o executável e o horário da instalação PowerShell. A tarefa diária roda na conta atual, enquanto a sessão estiver aberta, sem guardar senha. O Agendador do Windows pode recusar o cadastro por política local.

```ps1
$script = "$env:LOCALAPPDATA\horash\tools\schedule_freshclam.ps1"
& $script                              # Apenas prévia
& $script -Action Enable -At '09:00'   # Habilitar ou trocar o horário
& $script -Action Disable              # Remover a tarefa do horash
```

## Desinstalar

```ps1
powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\horash\tools\uninstall.ps1"
```

O desinstalador remove:

- a pasta `%LOCALAPPDATA%\horash`, incluindo `.venv`, ClamAV, YARA, docs e shim;
- os atalhos da área de trabalho e do menu Iniciar;
- o diretório do shim do PATH do usuário.

Ele **não** remove:

- o Python instalado;
- pacotes `pip` instalados no Python do usuário;
- o cache de browsers do Playwright (normalmente em `%LOCALAPPDATA%\ms-playwright`);
- arquivos temporários que tenham sobrado de um scan interrompido.

## Instaladores `.exe` (opcional, build local)

Há dois projetos Inno Setup para build local. `tools/horash_setup.iss` baixa os motores durante a instalação. `tools/horash_setup_offline.iss` inclui os motores no pacote. A consulta ao VT sempre requer rede e a consulta pelo site também depende de Chromium disponível. As releases públicas distribuem scripts. Veja [desenvolvimento](development.md#build).

## Sessão e privacidade

- Sem `localStorage`, cookies ou telemetria.
- A bandeja e a API key vivem só na memória e são limpas em `beforeunload`.
- O modo automático envia o hash ao VT. Em **Somente local**, o hash permanece na máquina. Os bytes do scan local passam por `127.0.0.1` e pelos motores locais.
- O temporário é apagado no `finally` do `/scan`; isso **não** é apagamento seguro e uma queda do processo pode deixar o arquivo em `%TEMP%`.

Veja [funcionalidades e limites](features.md) e [segurança e privacidade](security.md).

## Problemas comuns

**`horash` não é reconhecido**

Abra um terminal novo. Confira se `%LOCALAPPDATA%\horash\bin` está no PATH do usuário; o shim é `horash.cmd`.

**`python` abre a Microsoft Store**

É o alias da Store, não um Python real. Instale o Python 3.11+ (winget, python.org ou Microsoft Store) e rode o instalador de novo. O `horash.bat` também ignora esse alias.

**Smart App Control bloqueia um `.exe` construído localmente**

O executável local não é assinado. Consulte a política de software do seu ambiente antes de instalar.

**ClamAV ou YARA aparecem como indisponíveis**

```ps1
powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\horash\tools\bootstrap.ps1"
```

Verifique também `/health/scan` na URL/porta impressa pelo app.

**O scrape do VirusTotal falha**

O scrape depende de Chromium, rede e do Cloudflare do VT. Reinstale o browser:

```ps1
& "$env:LOCALAPPDATA\horash\.venv\Scripts\python.exe" -m playwright install chromium
```

Você também pode usar uma chave em **Config → VirusTotal API** ou selecionar **Somente local**. Veja [limitações](features.md#limitações-conhecidas).

**A porta 8765 está ocupada ou reservada**

O `main.py` tenta 8765 e, se o bind falhar (porta em uso ou faixa reservada pelo Hyper-V/WinNAT), sobe em uma porta efêmera. Use a URL impressa no console. Se precisar fixar a porta, feche o processo que a usa ou ajuste `PORT` em `src/server.py`.

**Antivírus sinaliza o `horash.exe`**

O binário é unsigned e o PyInstaller às vezes gera falso positivo. Prefira a instalação via `install.ps1`/`horash.bat`. Não há assinatura de código no projeto.
