# Segurança e privacidade

[← Funcionalidades](features.md) · [README](../README.md) · [Arquitetura →](architecture.md)

## Modelo de ameaça

O horash é um app local de usuário único. O servidor HTTP não tem autenticação e roda em loopback (porta preferida 8765, com fallback efêmero); qualquer processo ou usuário local consegue chamá-lo. As defesas de `Host`/`Origin`/`Sec-Fetch-Site` existem para impedir que uma página web aberta no navegador faça requests cross-site para o servidor local (CSRF/DNS rebinding), não para conter malware local.

O app não é um sandbox: ClamAV e YARA recebem o arquivo temporário ou o original selecionado no diálogo nativo e o processo do app tem acesso ao disco do usuário.

## Fluxo de dados

| Dado | Para onde vai |
|---|---|
| Bytes do arquivo | Ficam na máquina. O fluxo de upload usa loopback. O fluxo direto lê o original com os motores locais. |
| SHA-256 | Fica local em **Somente local**. No modo automático, vai ao VirusTotal por API ou site. Ativar o modo local não desfaz envios anteriores. |
| API key do VT | Vai direto do navegador para `virustotal.com`; o servidor local não a recebe. |
| Stats do VT | Voltam para a UI; não são persistidos. |
| Telemetria | Nenhuma. |

O horash **não** faz upload do arquivo ao VirusTotal. A consulta é sempre por hash. Se o hash não existe no VT, não há resultado.

## Seleção nativa

Na janela WebView2, `window.expose` disponibiliza cinco operações de seleção, hash, progresso, scan e liberação. O diálogo do Windows fornece os caminhos. O JavaScript recebe nome, tamanho e identificador aleatório de sessão. As operações conferem a URL da janela. A ponte recusa caminhos de rede, arquivos alterados e identificadores desconhecidos. A leitura bloqueia alterações e a conferência de SHA-256 antecede o scan. Limpar ou recarregar descarta as seleções. O servidor HTTP não recebe caminhos livres.

## Servidor local

- Escuta somente em loopback (`HOST = "127.0.0.1"`), na porta preferida 8765 ou em uma porta efêmera.
- Rejeita `Host` que não seja `localhost`, `127.0.0.1` ou `::1`.
- Rejeita `Origin` que não seja local (inclui `null`).
- Rejeita `Sec-Fetch-Site: cross-site` e `same-site`.
- CORS só ecoa origem local permitida.
- `Cache-Control: no-store` em todas as respostas.
- `/open` e `/vt-scrape` validam hash SHA-256 (64 hex) antes de qualquer ação.
- `/scan` sanitiza `X-Filename` com `unquote` + `basename` + limite de 255 caracteres; o nome é só metadado e nunca vira caminho.
- `/scan` limita o corpo a 10 GiB e detecta upload truncado.
- A UI e os arquivos estáticos são servidos de `web/`; não há endpoint para ler arquivos arbitrários do disco.

Isso não impede um processo local de chamar a API, ler a resposta ou rodar um scan. Para uso em máquina compartilhada, trate o app como ferramenta de confiança local. O servidor também limita a **3 scans simultâneos** (`503`) e recusa upload sem espaço em `%TEMP%` (`507`) para reduzir exaustão local.

## clamd local

Para evitar recarregar as assinaturas em cada arquivo, o horash sobe um `clamd` próprio na primeira verificação:

- escuta somente em `127.0.0.1:33110`;
- não tem autenticação; qualquer processo local pode falar com o daemon;
- o config e o log ficam em `clamav/horash-clamd.conf` e `clamav/horash-clamd.log`;
- é encerrado ao fechar a janela; se o processo cair, pode ficar rodando até a próxima execução reutilizá-lo;
- `HORASH_CLAMD=0` desativa o daemon e volta ao `clamscan`;
- `HORASH_CLAMD_PORT` muda a porta.

O daemon roda com o mesmo usuário do app e lê o arquivo temporário pelo caminho. Ele não amplia o acesso a arquivos além do que o processo do app já tem.

## Arquivo temporário

O `/scan` grava o corpo em um `NamedTemporaryFile(delete=False, suffix=".bin")` em `%TEMP%`, roda os engines e remove o arquivo no `finally`.

- O nome é aleatório; o nome original não é usado no disco.
- Se o processo for morto (Task Manager, queda de energia), o `finally` pode não rodar e o `.bin` pode ficar em `%TEMP%`.
- A remoção é lógica, não segura: não há sobrescrita. O conteúdo pode ser recuperável no disco.
- O scan é somente leitura; o arquivo original não é alterado.

## API key

- Fica no valor do campo `#apiKey` (input `type=password`), apenas em memória.
- É enviada pelo navegador/WebView direto para `https://www.virustotal.com/api/v3/files/{hash}` no header `x-apikey`.
- O servidor local não vê a key e ela não é gravada em disco, log ou `localStorage`.
- É limpa em `beforeunload` (fechar/recarregar).
- Ferramentas de desenvolvedor do WebView/navegador podem inspecionar a memória enquanto a página está aberta.

## Modo anônimo do VT

`/open` tenta, nesta ordem:

1. Chrome `--incognito`;
2. Edge `--inprivate`;
3. Firefox `--private-window`;
4. navegador padrão, sem flags de anonimato.

O modo privado evita histórico/cookies locais, mas não esconde a consulta do VirusTotal, do provedor ou da rede. O botão só abre o relatório; não faz upload.

## Scrape sem API key

No modo automático sem chave, o servidor abre o site em Chromium headless com sandbox habilitado, identificação padrão do navegador e uma sessão nova. O scraper lê o resumo, a data da análise e as respostas dos motores quando disponíveis.

A consulta sai da sua máquina para o VT normalmente. Cloudflare pode bloquear; o modo não é garantido.

## Downloads e checksums

O `install.ps1` e o `bootstrap.ps1` baixam de:

- `github.com/seiti-kg/horash` (código e scripts);
- `github.com/Cisco-Talos/clamav` / `clamav.net` (ClamAV 1.5.5, SHA-256 conferido);
- `github.com/VirusTotal/yara` (YARA 4.6.0, SHA-256 fixado no instalador);
- `github.com/YARAHQ/yara-forge` (regras, SHA-256 exigido);
- `winget` (Python, se necessário);
- PyPI (`requirements.txt`);
- CDN do Playwright (Chromium).

O script do branch baixa `main`. Nas próximas releases o workflow fixa a tag, o commit e o SHA-256 do ZIP no instalador publicado. A verificação detecta alteração do pacote em relação ao instalador. A confiança inicial depende da origem do script. Audite a origem e o commit antes da execução. O aplicativo e os scripts não possuem assinatura de código.

## Boas práticas

- Escolha **Somente local** antes de inserir arquivos sensíveis. O hash já consultado não pode ser retirado do VT.
- Use uma API key quando precisar de consultas externas mais previsíveis.
- Atualize o banco com `freshclam` e revise também a versão dos executáveis.
- O veredito **Limpo** descreve o resultado dos motores. Ainda pode haver ameaças desconhecidas.
- Feche a bandeja ao terminar. Uma queda do processo pode deixar temporários em disco.
