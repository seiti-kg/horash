# horash — Mapa de melhorias de 17/12/2026

Revisão da árvore de trabalho local sobre `8338c92`, incluindo a [estabilização de 16/12](auditoria-2026-12-16.md). As alterações descritas no acompanhamento compõem a [prévia 0.4.1-beta](https://github.com/seiti-kg/horash/releases/tag/v0.4.1-beta).

## Acompanhamento após a implementação

O levantamento abaixo preserva o diagnóstico anterior às mudanças. O [roteiro de validação da versão 0.4.1-beta](validacao-0.4.1-beta.md) relaciona cada proposta à solução e ao teste manual. Os itens 1 a 8 e 11 foram implementados. O item 9 inclui versão, commit, ZIP com SHA-256 e recuperação independente do app e de cada motor. No item 10, falta validar os setups em Windows com ISCC. Os itens 12 e 13 têm implementações locais de seleção nativa e fila de hashes com uma ou duas vagas.

### Verificação local em 17/12

| Área | Resultado |
|---|---|
| Atalho e comando | O launcher encerra sem teclado. Em uma execução com WebView2 oculto, iniciada por `horash.cmd`, o processo do terminal terminou com código 0 em 2,1 s após fechar a janela. O scan já havia terminado. Requisições ativas podem prolongar o encerramento para permitir a limpeza. |
| Scan e privacidade | Um arquivo benigno de 27 bytes em **Somente local** passou pelo servidor e pelos dois motores reais. O resultado foi completo, sem consulta ao VT. O temporário foi excluído e o daemon encerrou. |
| Desempenho | Em duas análises reais consecutivas no repositório, o primeiro scan levou 14,6 s e o segundo, 0,24 s. É uma amostra local com o daemon já carregado na segunda execução. |
| Fila manual | No teste com 100 arquivos e duas vagas ocupadas, o enfileiramento passou de 100 reconstruções da tabela para zero. |
| Instalação | Os 43 arquivos comparados entre o repositório e a instalação coincidiram. O ambiente instalado passou em `pip check`. Uma falha simulada na criação do ambiente restaurou a versão anterior no teste isolado. |
| Automação | Os 86 testes passaram em Python 3.11 e 3.14. Passaram também os testes PowerShell dos instaladores, a análise estática com Ruff e a verificação de sintaxe dos dois scripts JavaScript. O CI remoto ainda precisa rodar. |

## Decisão de arquitetura

Manter Python, servidor loopback, interface sem framework, hash local e estado efêmero. Preservar [privacidade da sessão](adr/0001-loopback-sem-persistencia.md) e [cobertura parcial explícita](adr/0002-veredito-parcial.md). A prioridade é corrigir a distribuição dos motores, tornar explícita a qualidade da evidência e reduzir trabalho repetido por arquivo.

## Compatibilidade e suporte

| Componente observado | Situação verificada | Decisão recomendada |
|---|---|---|
| ClamAV 1.5.4 no projeto, no atalho e em `tools/install_clamav.ps1:6` | A [release 1.5.5](https://github.com/Cisco-Talos/clamav/releases/tag/clamav-1.5.5) corrige falhas que afetam 1.5.4, incluindo CVE-2026-76422, CVE-2026-76411 e CVE-2026-76415. A [política de suporte](https://docs.clamav.net/faq/faq-eol.html) exige patches atuais. | Atualizar o motor e a soma do pacote oficial x64. Verificar também instalações existentes. O freshclam atualiza o banco. |
| YARA 4.5.2 | O [YARA clássico](https://github.com/VirusTotal/yara) está em manutenção. Existe [4.6.0](https://github.com/VirusTotal/yara/releases/tag/v4.6.0). | Homologar versão estável com distribuição Windows verificável. Recompilar as regras. Avaliar [YARA-X](https://virustotal.github.io/yara-x/blog/yara-x-is-stable/) em paralelo com o clássico em testes de compatibilidade. |
| Checkout v4, setup-python v5, action-gh-release v2 | Os três manifestos declaram [Node 20, em fim de vida](https://nodejs.org/en/about/previous-releases). O Node do terminal não determina esse runtime. | Migrar para versões com Node 24 como [checkout v6](https://raw.githubusercontent.com/actions/checkout/v6/action.yml), [setup-python v6](https://github.com/actions/setup-python#breaking-changes-in-v6) e [action-gh-release v3](https://raw.githubusercontent.com/softprops/action-gh-release/v3/action.yml). Fixar SHA revisado e testar em workflow sem publicação. |
| Python 3.12.10 local, 3.11 no CI e fallback 3.11.9 | As séries [3.11 e 3.12](https://devguide.python.org/versions/) estão na fase de segurança, com fim previsto em outubro de 2027 e 2028. O [patch local foi substituído](https://www.python.org/downloads/release/python-31210/). | Testar 3.11 e 3.14 com WebView2, empacotamento, Playwright e yara-python. Escolher versão padrão Windows homologada e manter a mínima enquanto coberta. |
| Windows 10/11 x64 | [Windows 10 Home e Pro](https://learn.microsoft.com/windows/release-health/release-information) saíram do suporte regular. [Playwright](https://playwright.dev/python/docs/intro#system-requirements) especifica Windows 11+ no desktop. | Windows 11 como plataforma principal. Separar compatibilidade legada de suporte verificado no Windows 10 e documentar exceções de ciclo de vida. |
| Playwright 1.65.3, pywebview 6.2.1 e PyInstaller 6.22.3 locais | `requirements.txt` aceita versões futuras sem limite e inclui ferramenta de build na instalação do usuário. | Separar dependências de execução, teste e build. Fixar conjunto homologado por ambiente e instalar em ambiente isolado do aplicativo. |
| js-sha256 0.9.0 embutido | Há [versões posteriores](https://github.com/emn178/js-sha256/releases). A idade por si só não prova defeito. | Verificar licença, origem e hash do artefato. Comparar com hashlib em arquivos vazios, limites de blocos, 50 MiB e arquivos reais acima de 4 GiB antes de trocar. |

## Fila priorizada

P0 exige ação antes de retomar análises de arquivos desconhecidos. P1 tem prioridade na próxima beta. P2 exige medição ou decisão de produto. Esforço P, M e G indica porte relativo de implementação e validação.

| Ordem | Prioridade / esforço | Evidência e ação | Critério de aceite |
|---|---|---|---|
| 1 | P0 / M | `tools/install.ps1:142–156` e `tools/bootstrap.ps1:50–65` pulam binário existente com banco. Atualizar ClamAV e verificar versão mínima na instalação, atualização, saúde e build offline. | Instalação com 1.5.4 migra sem perder banco. Verificar clamscan e clamd após reinício. Se falhar, mostrar motor desatualizado e cobertura parcial. |
| 2 | P1 / M | `tools/install_yara.ps1:19–45` remove regras antes do download, tenta versões fora de ordem e aceita ZIP por tamanho. Preparar em pasta isolada, validar integridade, compilar e testar antes da troca. | Download inválido ou compilação falha preservam a cópia anterior. Regras compiladas são invalidadas ao mudar a versão do motor. |
| 3 | P1 / M | `web/app.js:67–74,769–795` aceita cobertura muito baixa e ignora idade. Exibir válidos/total, origem e data. Definir cobertura e prazo de validade por política explícita. | Um válido e 69 timeouts, data vencida e dados sem data são cenários testados. Política conservadora encaminha casos inconclusivos ao scan dentro do limite. |
| 4 | P1 / M | `web/app.js:521–563` aguarda o cooldown e a repetição dentro da fila serial. Liberar o scan local do item elegível no primeiro bloqueio e permitir continuar o lote localmente. | Com VT indisponível por 60 s, um pequeno arquivo elegível começa o scan antes da nova consulta. Preservar pedidos manuais e evitar duplicidade. |
| 5 | P1 / M | `src/vt_scrape.py:102–108` define Chrome 124, desabilita sandbox e modifica webdriver. Configurar navegação padrão, testar `chromium_sandbox=True` explicitamente e tratar bloqueios como indisponibilidade. [Opções do Playwright](https://playwright.dev/python/docs/api/class-browsertype#browser-type-launch). | Nenhum disfarce de navegador, sandbox validada no Windows. A aplicação funciona sem Chromium via modo local ou API. |
| 6 | P1 / M | `web/app.js:419–449,614–642,699–702` redesenha a tabela e ordena a fila por inserção. Agrupar inserções, ordenar uma vez, indexar por ID e atualizar células alteradas no próximo quadro. | Na inclusão manual de 100 itens com as vagas ocupadas, obter no máximo uma renderização completa. Preservar seleção, foco, detalhes e precedência manual. |
| 7 | P1 / P | `web/app.js:566–590` põe arquivos acima de 10 GiB primeiro mesmo sem scan possível. O lote manual ocupa as vagas antes de todos os candidatos entrarem na fila. | Priorizar apenas 650 MiB < tamanho ≤ 10 GiB. Testar lote misto com duas vagas livres, sem interromper scans ativos. Tratar arquivo vazio antes do POST rejeitado em `src/server.py:270`. |
| 8 | P1 / M | `src/scanner.py:282–323` trata porta aberta como daemon pronto. `check_scanners` informa caminhos. Separar presença, disponibilidade e versão efetivamente carregada. | Testar conflito de porta, processo encerrado e banco alterado. Exigir resposta válida do clamd e recorrer ao clamscan se não for possível validar o serviço. |
| 9 | P1 / M | `tools/install.ps1:7–11,84–124` baixa main e substitui código antes de validar dependências. A tag não reproduz o aplicativo instalado. | Release usa artefato imutável verificado. Canal main explícito. Atualização com erro restaura versão anterior. Exclusão mútua por destino. |
| 10 | P1 / M | `scripts/build_setup.bat:19–39` pode reutilizar EXE anterior. O setup offline inclui motores externos e o spec também pode embuti-los. Chromium não tem provisionamento explícito nos setups. | Gerar builds limpos, validar versão e instalação em Windows sem Python e sem cache de navegador. Uma cópia de cada motor por instalação. Declarar recursos indisponíveis offline. |
| 11 | P1 / P | `.github/workflows/ci.yml` e `release.yml` duplicam validações. Migrar ações, separar teste de publicação e explicitar Node para checagem JS. | A mesma suíte roda no push, PR e tag. Permissão de escrita só no job de publicação. Nenhum teste de navegador pulado no CI. |
| 12 | P2 / G | O servidor copia até 10 GiB por arquivo. Avaliar seleção nativa via WebView com identificação opaca e leitura consistente. | Hash e scan devem representar o mesmo conteúdo, inclusive se o arquivo mudar. Evitar endpoint HTTP de caminho livre. Manter fallback do navegador. |
| 13 | P2 / M | A UI mantém File e detalhes de cada engine. Hash sequencial por chamada de addFiles, com possibilidade de chamadas simultâneas. | Medir memória e latência em lotes reais, limitar concorrência global e comparar 1 e 2 Workers antes de criar pool. Não persistir chaves, nomes ou resultados. |

## Fluxo recomendado

1. Oferecer **somente local**, **API por hash** e **consulta pelo site** de maneira explícita. Hoje o campo vazio anuncia modo link em `web/index.html:91`, mas dispara a consulta automática. Conservar o comportamento atual até decidir a configuração padrão. Informar antes do envio que o hash sai da máquina.
2. Validar limites, calcular SHA-256 e compartilhar apenas consultas pendentes do mesmo hash. Preservar a política local acima de 650 MiB até revisão do requisito. O [endpoint de relatório](https://docs.virustotal.com/reference/file-info) recebe um identificador, portanto esse corte não é uma restrição de consulta por hash.
3. Para 650 MiB < tamanho ≤ 10 GiB, iniciar scan local após o hash e consultar VT separadamente. Para arquivos maiores, manter hash e VT e sinalizar a limitação. No modo somente local, deixar claro quando nenhum motor pode executar.
4. Para os menores, validar detecções, consistência, cobertura e idade. Em falha temporária, disponibilizar o scan sem reter o processamento local pelo cooldown. A [API pública](https://docs.virustotal.com/reference/public-vs-premium-api) tem limites de quatro consultas por minuto e 500 por dia, além de restrições de uso comercial. O intervalo de 16 s não controla a cota diária compartilhada. Com 100 hashes distintos, a última consulta começa no mínimo 26 min 24 s após a primeira.
5. Exibir os resultados local e remoto separadamente. Manter alertas quando houver discordância. Mostrar o motivo do scan, a cobertura e a data disponível. Não converter ausência de evidência em aprovação.

## Medições locais

Chromium 159.0.8154.6 headless e página servida em loopback. Lotes sintéticos com SHA-256 pronto, 70 resultados por arquivo, primeiro selecionado e sem rede externa. Descartei o aquecimento. Medi JavaScript e layout forçado com `performance.now()` e `document.body.offsetHeight`. Não inclui pintura na tela, hash real, disco ou motores.

| Arquivos | Recriar tabela, mediana de 7 | Atualizar uma linha, mediana de 21 |
|---:|---:|---:|
| 100 | 26,8 ms | 0,5 ms |
| 500 | 106,8 ms | 3,1 ms |
| 1.000 | 180,4 ms | 10,9 ms |

Em outra execução, com as duas vagas ocupadas e 100 arquivos com hash, chamar `scanAllLocal()` produziu 100 chamadas a `render()` e levou 343,1 ms para enfileirar. Houve um único cálculo forçado de layout ao final do lote. Esse tempo não representa 100 pinturas nem deve ser estimado multiplicando as medianas acima.

Com duas vagas livres, simulei um lote manual de 1, 2, 701 e 800 MiB e registrei os IDs no início da função executora, sem transferir arquivos. Começaram os de 1 e 2 MiB. O processamento deve inserir todos os candidatos antes de liberar a fila para garantir a prioridade dos grandes.

Dois casos sintéticos também retornaram `true` em `vtPassedClean`. O primeiro tinha um `undetected` e 69 timeouts, mesmo com data atual. O segundo tinha um `undetected` e data Unix 1. A política atual aceita esses casos. O limiar aceitável ainda precisa ser definido.

## Sequência de entrega proposta no levantamento inicial

1. Corrigir motor e caminho de atualização. Validar instalação anterior, instalação limpa, rollback e build offline.
2. Atualizar CI, validar decisões de triagem e eliminar bloqueios de fila. Registrar os critérios acima no planejamento quando o GSD for inicializado.
3. Agrupar renderizações e comparar as mesmas medições no Chromium e no WebView2.
4. Avaliar YARA-X, scan nativo e paralelismo com lotes representativos, incluindo arquivos grandes reais. Adiar troca de framework, persistência e múltiplos Chromium até surgir evidência de benefício.
