# Funcionalidades e limites

[← Uso](usage.md) · [README](../README.md) · [Arquitetura →](architecture.md)

## Escopo atual

O horash faz triagem de arquivos em lote no Windows. Você escolhe entre o modo automático, que consulta apenas o SHA-256 no VirusTotal, e **Somente local**, que mantém também o hash na máquina. Para impedir qualquer consulta externa, marque a opção antes de adicionar os arquivos.

- **Hash local** com WebCrypto para arquivos abaixo de 50 MiB e streaming em blocos de 4 MiB via Web Worker a partir desse tamanho.
- **VirusTotal** via API oficial com chave ou Playwright sem chave. O painel mostra origem, data, cobertura e detalhes por motor. Falta de cobertura ou divergência de resultados impede a dispensa do scan.
- **Scan local** com ClamAV e YARA em paralelo, até dois arquivos por vez. A fila prioriza arquivos elegíveis acima de 650 MiB. Acima de 2000 MiB, apenas um scan por vez. Pedidos manuais permanecem na fila mesmo após resposta favorável do VT.
- **Bandeja** com seleção, arrastar e soltar, Ctrl+V, ações em lote e barra de progresso por arquivo finalizado. A tabela continua ordenada por tamanho.
- **Janela nativa** em pywebview/WebView2 com alternativa no navegador. O servidor usa apenas loopback e o aplicativo mantém a sessão em memória.

Os [critérios de dispensa](usage.md#2-virustotal-por-hash) exigem pelo menos 10 resultados válidos, cobertura mínima de 80%, relatório dos últimos 30 dias, nenhuma detecção e dados coerentes. Um arquivo acima de 650 MiB sempre passa pela análise local se tiver até 10 GiB ou se for selecionado em **Direto do disco**.

## Status atual

| Item | Estado |
|---|---|
| Versão do app | [0.4.1-beta](https://github.com/seiti-kg/horash/releases/tag/v0.4.1-beta), definida em [src/version.py](../src/version.py). |
| Plataforma | Windows 11 x64 como principal e Windows 10 x64 como legado. |
| Instalação | Ambiente `.venv` próprio com Python 3.11+. O instalador tenta Python 3.14 via WinGet se necessário. |
| Motores do instalador | ClamAV 1.5.5 e YARA 4.6.0 para Windows x64. |
| Distribuição | O script da branch acompanha `main`. O workflow atual fixa o instalador de cada nova release no commit publicado. A tag anterior `v0.4.0-beta` ainda usa o modelo antigo. |
| Instaladores `.exe` | Artefatos de build local. A prévia distribui três scripts PowerShell e o pacote de código `horash.zip`. |
| Testes | `unittest`, Chromium com páginas locais, verificações PowerShell e teste opcional de regra YARA benigna. |

Consulte [uso](usage.md), [endpoints HTTP](reference/endpoints.md) e [motores](reference/engines.md) para detalhes.

## Limitações conhecidas

### Limites numéricos

| Item | Limite | Efeito |
|---|---|---|
| Consulta ao VirusTotal | Sem limite de tamanho do arquivo | O modo automático consulta o SHA-256. |
| Prioridade local | Mais de 650 MiB com scan disponível | O scan entra na fila logo após o hash. |
| ClamAV | 2000 MiB | Acima disso, o YARA ainda roda e a cobertura fica parcial. |
| Upload para `/scan` | De 1 byte a 10 GiB | Vazios e uploads maiores recebem **N/A** local. |
| Direto do disco | Arquivos regulares locais no Windows | Dispensa o upload e aceita mais de 10 GiB. |
| Hash em memória | Abaixo de 50 MiB | A partir de 50 MiB, os blocos de 4 MiB são processados em sequência. |
| Timeout do ClamAV | 600 s | Falha do motor deixa a cobertura parcial. |
| Timeout do YARA | 300 s ou 600 s acima de 2000 MiB | Falha do motor deixa a cobertura parcial. |
| Inatividade do upload | 60 s | O servidor encerra o recebimento com HTTP 408. |
| Consulta ao VT | 55 s por tentativa da interface | O scraper também tem limites internos de navegação e leitura. |
| [API pública do VT](https://docs.virustotal.com/reference/public-vs-premium-api) | 4 consultas por minuto, 500 por dia | A interface espaça inícios de consultas pela API em pelo menos 16 s. |

### Limites de cobertura

- **VirusTotal** pode não ter relatório para o hash. A consulta via site também depende de Chromium, rede e formato da página. Durante um bloqueio temporário, os scans dos arquivos elegíveis podem começar enquanto a fila aguarda a nova tentativa.
- **Um único motor não produz um resultado local Limpo.** Pelo menos uma detecção resulta em **Infectado**, inclusive se a cobertura for parcial. Uma regra YARA pode gerar falso positivo. A ausência de alertas não garante segurança.
- **Atualização de assinaturas** exige `freshclam`. O horash mostra a data local do arquivo diário e fornece um [agendamento opcional](usage.md#agendamento-opcional-do-freshclam). Atualizar o banco e substituir o executável do ClamAV são operações diferentes.
- **Arquivos acima de 10 GiB** exigem a opção **Direto do disco** na janela nativa. A [CLI por caminho](usage.md#arquivos-acima-de-10-gib) ainda respeita o limite do ClamAV e o timeout do YARA.
- **O scan HTTP cria uma cópia temporária** em `%TEMP%`. O servidor reserva espaço para uploads ativos e tenta remover cada cópia ao final. Uma queda do processo pode deixar resíduos.
- **Duração do lote** depende do tamanho dos arquivos, da fila VT e dos motores. A barra mede quantos arquivos terminaram. Um erro ou uma limitação também pode encerrar o processamento de um arquivo.
- **Cancelamento parcial.** A ação **Limpar** descarta a fila pendente e solicita o encerramento do YARA em scans diretos acima de 2000 MiB. Outros trabalhos já iniciados podem terminar durante a limpeza.

### Limites de plataforma e sessão

- O servidor prefere `127.0.0.1:8765` e pode escolher uma porta efêmera. Ele verifica origem das requisições e não autentica processos locais.
- O daemon ClamAV usa por padrão `127.0.0.1:33110`. Defina `HORASH_CLAMD=0` para usar `clamscan`.
- Recarregar ou fechar a página descarta bandeja e chave da API. Ativar o modo local durante o lote não desfaz requisições já enviadas.
- O launcher sai automaticamente com o aplicativo. Um console criado pelo atalho fecha após a limpeza. Um terminal pré-existente permanece aberto. Na alternativa via navegador, **Ctrl+C** encerra o servidor.
- A versão Windows 10 é legada. O Playwright pode exigir uma plataforma mais recente. O app não se atualiza automaticamente e os executáveis de build local não têm assinatura de código.

### Cobertura e limitações de teste

A suíte inclui regressões de UI e do scraper em Chromium com páginas locais. As páginas públicas do VT podem mudar independentemente das fixtures. O CI também executa Ruff e valida a sintaxe JavaScript. Consulte [desenvolvimento](development.md#lint).

## O que o horash não faz

- Não envia o arquivo para o VirusTotal.
- Não instala driver, serviço ou proteção em tempo real.
- Não bloqueia execução nem quarentena arquivos.
- Não limpa o arquivo original; o scan é somente leitura.
- Não funciona em Linux/macOS.
- Não tem telemetria.

## Roadmap e pendências

Os critérios de aceitação e o estado da distribuição estão no [roteiro de validação](validacao-0.4.1-beta.md).

- Repetir testes de instalação limpa e de atualização em ambientes Windows independentes.
- Medir tempo e memória em lotes representativos no WebView2.
- Definir identidade e certificado para assinar os executáveis locais.

Essas pendências não são compromisso de prazo. Limitações de operação e escopo estão acima; comportamento atual está em [uso](usage.md).
