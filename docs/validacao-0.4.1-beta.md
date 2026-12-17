# horash 0.4.1-beta · mudanças e validação manual

Este roteiro acompanha a [prévia 0.4.1-beta](https://github.com/seiti-kg/horash/releases/tag/v0.4.1-beta) de 17/12/2026. O [mapa inicial](mapa-melhorias-2026-12-17.md) traz a situação antes dos ajustes. Os números 1 a 13 abaixo correspondem às propostas daquele mapa.

## Preparação

Use cópias descartáveis de arquivos benignos. Para testar sem consultas externas, marque **Somente local** antes de adicionar arquivos. Os testes de VT automatizados usam respostas simuladas e não precisam de uma chave real. Uma consulta real ao VT compartilha o hash e o endereço IP.

Execute os comandos de desenvolvimento na raiz do repositório, no ambiente de [testes](development.md#testes). Para comparar o hash, rode `Get-FileHash -Algorithm SHA256 -LiteralPath 'C:\teste\amostra.txt'` e ignore diferenças de maiúsculas e minúsculas. Para observar a fila, escolha pelo menos três arquivos. O primeiro scan pode levar mais tempo para carregar o banco do ClamAV.

## O que mudou e como verificar

| Ref. | Proposta | Solução aplicada | Teste manual | Resultado esperado e sinal de regressão |
|---|---|---|---|---|
| 1 · P0 | Atualizar o ClamAV e identificar executáveis antigos | ClamAV 1.5.5, versão efetiva na aba Config, validação do pacote e da resposta do daemon | Abra **Config**, confira o ClamAV e faça dois scans do mesmo TXT em **Somente local**. | Versão 1.5.5 e dois resultados completos com os dois motores prontos. Uma falha do ClamAV deve aparecer, sem veredito completo. |
| 2 · P1 | Atualizar o YARA sem perder regras | YARA 4.6.0, conferência de SHA-256 e recompilação antes da troca | Confira a versão em **Config**. Rode `powershell -NoProfile -ExecutionPolicy Bypass -File tests/test_install_yara.ps1`. | O teste isolado aprova a atualização e confirma que pacotes inválidos preservam as regras anteriores. |
| 3 · P1 | Evitar dispensa por evidência fraca do VT | Resumo e detalhes coerentes, zero detecções, pelo menos 10 análises válidas, cobertura de 80% e idade de até 30 dias | Rode o bloco **Interface** abaixo e confira os cenários de data, cobertura e detecção. Se usar um arquivo público com relatório antigo, abra o detalhe do VT. | Dados insuficientes resultam em **Inconclusivo** ou detecção e indicam o motivo do scan local. Uma dispensa indevida é regressão. |
| 4 · P1 | Evitar travar a fila local durante bloqueio do VT | Uma fila de VT, repetição limitada e liberação da análise local no primeiro bloqueio | No bloco **Interface**, confira os casos com `cooldown`. Na interface, ative **Somente local** durante um lote benigno pendente. | Os arquivos elegíveis entram na fila local. Os já enviados ao VT não podem ser retirados. Não deve haver dois scans automáticos do mesmo item. |
| 5 · P1 | Melhorar a execução do navegador do VT | Chromium com sandbox, identidade padrão e captura consistente de data e resultados | Execute `python -m unittest discover -s tests -p test_vt_scrape.py -v`. | Os cenários locais de captura, erro e bloqueio passam. Isso não garante disponibilidade do site externo. |
| 6 · P1 | Evitar reconstruir a tabela a cada arquivo | Atualização de linhas por quadro, seleção por ID e progresso do lote | Adicione dezenas de arquivos, selecione uma linha e acione **Scan local**. | O item selecionado permanece aberto e o contador chega ao total mesmo quando há falhas. No teste de 100 itens com vagas ocupadas, o enfileiramento passou de 100 reconstruções para zero. |
| 7 · P1 | Respeitar prioridade, pedidos manuais e limites | Ordenação antes de ocupar vagas, prioridade acima de 650 MiB apenas se houver scan possível, tratamento de vazios | Com hashes já prontos, acione **Scan local** em um lote com 1 MiB, 701 MiB, 800 MiB e um arquivo vazio. | Com vagas livres, os arquivos de 701 e 800 MiB iniciam primeiro. O vazio recebe hash e **N/A**. Um pedido manual permanece mesmo se o VT aprovar. |
| 8 · P1 | Conferir o serviço real e fechar sem pausa no terminal | Verificação de versão do clamd, alternativa clamscan e saída do launcher sem espera por teclado | Abra pelo atalho, analise um TXT, espere terminar e feche a janela. Repita digitando `horash` em um terminal existente. | O console criado pelo atalho encerra sem pedir uma tecla. O outro terminal volta ao prompt. Com requisição ativa, a limpeza pode levar mais tempo. Em fallback de navegador, use Ctrl+C. |
| 9 · P1 | Tornar instalação e release verificáveis | Ambiente isolado, bloqueio da troca do aplicativo, restauração em falha e ZIP com commit e SHA-256 na release | Rode `powershell -NoProfile -ExecutionPolicy Bypass -File tests/test_install.ps1`. | O teste recusa tag divergente e ZIP alterado e restaura o ambiente anterior em erro simulado. O canal direto de `main` continua acompanhando o branch. |
| 10 · P1 | Evitar build antigo e colisão de instalações | Versão em `src/version.py`, verificação do conteúdo do EXE e diretório Inno separado | Rode `scripts\build.bat` e o bloco **Instaladores**. Em VM com ISCC, compile e instale as duas variantes separadamente. | Build atual contém os scripts e o backend. Os instaladores devem coexistir com a instalação PowerShell. Um teste pulado por ISCC ausente deixa a compilação pendente. |
| 11 · P1 | Unificar CI e impedir release divergente | CI chamado pela release, Python 3.11 e 3.14, Ruff, Node e testes de PowerShell | Execute os blocos abaixo. Quando houver publicação autorizada, confira os jobs `checks` e `publish` no GitHub Actions. | Checks aprovados antes do envio. A tag precisa coincidir com a versão. A release inclui três scripts e `horash.zip`. |
| 12 · P2 | Permitir scan local acima de 10 GiB e evitar cópia | **Direto do disco** no WebView2, identificador por sessão e segunda leitura do SHA-256 antes dos motores | Use **Somente local → Direto do disco** com arquivo regular local acima de 10 GiB. Repita via **Selecionar**. Compare o hash em ambos. | Mesmo SHA-256. Na seleção direta, sem POST do arquivo e sem temporário desse tamanho. Com YARA concluído sem alertas, aparece **Parcial** pelo limite do ClamAV. A entrada via upload mostra **N/A**. |
| 12a | Recusar arquivos alterados entre hash e análise | Identidade e digest conferidos sob bloqueio de gravação e remoção durante a leitura | Após um scan direto, altere a cópia de teste e clique em **Scan local** novamente, sem selecionar outra vez. | A análise é recusada e pede nova seleção. O resultado anterior não deve reaparecer como válido para o conteúdo novo. |
| 12b | Reduzir pressão de memória do YARA | Um YARA acima de 2000 MiB por vez no processo. Windows recebe limite de 1 GiB de memória residente para esse filho. Prazo de 600 s para a base compilada em arquivos grandes | Selecione dois arquivos acima de 2000 MiB e um TXT. Observe **Detalhes** no Gerenciador de Tarefas. Use **Limpar** em um scan direto grande. | Apenas um scan grande simultâneo. Um menor pode usar a outra vaga. O pedido de cancelamento encerra o YARA grande da seleção direta. O limite depende da chamada ao Windows e não limita a memória total do sistema. |
| 13 · P2 | Acelerar o hash sem multiplicar tarefas entre lotes | Uma fila para todas as entradas, limite de uma ou duas vagas em **Config → Hash local** | Rode `python scripts/benchmark_hash.py`. Na tela, compare quatro arquivos de 64 MiB com uma e duas vagas, usando **Selecionar**. | Os hashes devem ser idênticos. Duas vagas podem acelerar lotes em SSD e consomem mais memória. Limpar durante o hash não deve repovoar a bandeja. |
| Sessão | Evitar consultas externas e resultados antigos | **Somente local**, cancelamento da fila e invalidação dos identificadores ao limpar ou recarregar | Ative o modo, adicione um arquivo, limpe e recarregue. | Sem consulta VT no modo local. A nova sessão começa sem chave, resultados ou seleção antiga. |
| Banco | Oferecer atualização diária opcional | Script de prévia, ativação e remoção para o usuário atual | Rode `powershell -NoProfile -ExecutionPolicy Bypass -File tools/schedule_freshclam.ps1` e o teste de agendamento abaixo. | A prévia mostra a configuração sem cadastrar tarefa. Para testar a execução real, siga o [guia de ativação e remoção](usage.md#agendamento-opcional-do-freshclam). |
| GSD | Rastrear entregas e pendências | Projeto, requisitos, roteiro, estado e verificações em `.planning/` | Com o GSD instalado, execute `$gsd-health` no assistente ou o comando do bloco **Planejamento**. | Status `healthy` sem avisos. A fase de distribuição continua aberta até a homologação e publicação. |

## Comandos de verificação

### Interface

```ps1
python -m unittest discover -s tests -p test_ui.py -v
python -m unittest discover -s tests -p test_hash_pool.py -v
python -m unittest discover -s tests -p test_native_files.py -v
python scripts/check_window.py
```

O último comando abre uma janela oculta com os motores reais. O teste substitui a escolha no diálogo por um arquivo benigno controlado. Faça também a seleção com o diálogo visível para conferir o comportamento do Windows.

### Instaladores

```ps1
python -m unittest discover -s tests -p test_build.py -v
Get-ChildItem tests/test_*.ps1 | ForEach-Object {
    powershell -NoProfile -ExecutionPolicy Bypass -File $_.FullName
    if ($LASTEXITCODE) { throw "Falha em $($_.Name)" }
}
```

Para validar os setups, use Inno Setup 6.3+ em ambiente próprio. `scripts\build_setup.bat --online` gera a variante online. `scripts\build_setup.bat` requer os motores, bases e regras locais para gerar também a offline. Em Windows limpo, verifique a aba **Config**, o funcionamento sem cache do Chromium e a preservação de arquivos pessoais após desinstalar.

### Suíte completa

```ps1
python -m ruff check src tests scripts --select F,E9
python -m compileall -q src tests scripts
python -m unittest discover -s tests -v
node --check web/app.js
node --check web/hash-worker.js
node --check web/hash-pool.js
```

### Planejamento

```ps1
node "$HOME/.codex/gsd-core/bin/gsd-tools.cjs" query validate.health
```

## Medições e limites da validação

- Em três rodadas de quatro arquivos de 64 MiB no Chromium local, uma vaga levou 4,54 s de mediana, com 79 MiB adicionais de memória privada. Com duas vagas, 2,48 s e 142 MiB. A medição cobre somente hash, sem VT nem motores.
- Um arquivo esparso de 10 GiB + 1 byte foi analisado pela ponte nativa com as regras locais. Antes do limite de memória, o YARA terminou em 233,7 s, com mais de 8 GiB residentes observados. O ClamAV foi ignorado pelo tamanho e o upload levou 0 ms. A primeira repetição com o limite de 1 GiB atingiu o prazo anterior de 300 s. O horash informou o erro. Na repetição com o novo prazo de 600 s, o YARA terminou em 165,3 s. Foram 163 amostras com máximo de aproximadamente 1 GiB residente. O mesmo hash foi obtido nas três execuções. A carga da máquina variou, portanto os tempos não demonstram por si só que o limite acelerou a varredura.
- O teste de arquivo esparso mede esse conteúdo e esse computador. Lotes de arquivos reais com formatos variados podem ter custos diferentes. Um timeout não equivale a uma análise limpa.
- As suítes em Python 3.11 e 3.14 encontraram 119 casos cada. Por versão, 118 passaram e a compilação Inno foi pulada por falta de ISCC. Quatro suítes PowerShell passaram. O build do EXE passou. Em repositório temporário, o pacote de validação reproduziu os 48 arquivos distribuídos.
- A preparação de release verifica o pacote contra o script distribuído. Não há assinatura de código. A publicação no GitHub, o Agendador de Tarefas real e a instalação com Inno em máquina limpa exigem validação separada.
