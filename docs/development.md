# Desenvolvimento

[← Arquitetura](architecture.md) · [README](../README.md) · [Uso →](usage.md)

## Rodar do código

```ps1
git clone https://github.com/seiti-kg/horash.git
cd horash
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt

# baixa ClamAV + YARA full (primeira vez: ~10+ min).
# sem isso, o YARA usa só o fallback de 11 regras e o ClamAV pode aparecer indisponível.
powershell -ExecutionPolicy Bypass -File tools/bootstrap.ps1

# necessário apenas para o scrape do VT sem API key:
python -m playwright install chromium

python src/main.py                 # app com janela pywebview
# ou:
python src/server.py               # só o servidor; use a porta impressa (preferida 8765)
# ou, no Explorer:
horash.bat
```

O `horash.bat` procura o Python de `.venv` ao lado do launcher e depois verifica `python`, `python3` e `py`. O processo devolve o controle ao terminal ao fechar a janela, após a limpeza do servidor.

## Estrutura do código

- `src/`: app Python (servidor, scanner, scrapers, entrypoint).
- `web/`: UI estática (HTML/CSS/JS, sem build de frontend).
- `tests/`: testes `unittest` com engines mockados.
- `tools/`: instaladores PowerShell, bootstrap e scripts Inno Setup.
- `scripts/`: automação de build local.
- `docs/`: esta documentação.
- `yara/fallback.yar`: 11 regras versionadas; `yara/rules/` e `clamav/` são gerados e ignorados.

Árvore completa e responsabilidades por módulo: [arquitetura](architecture.md#estrutura-do-repositório).

## Testes

```ps1
python -m pip install -r requirements/test.txt
python -m playwright install chromium
Get-ChildItem tests/test_*.ps1 | ForEach-Object {
    powershell -NoProfile -ExecutionPolicy Bypass -File $_.FullName
    if ($LASTEXITCODE) { throw $_.Name }
}
python -m unittest discover -s tests -v
```

A suíte usa `unittest`. Sem o pacote Playwright, os casos de navegador são pulados. Com Playwright, instale também o Chromium. A integração opcional de `yara-python` usa uma regra benigna. O CI instala ambos. As consultas ao VT são simuladas localmente.

- fluxo de upload, limites, concorrência, deduplicação, Worker e decisões da UI (`tests/test_ui.py`);

- contrato de veredito (`tests/test_scanner.py`): limpo, infectado, parcial, engine indisponível, nenhum engine;
- seleção de regras: full vs fallback, `.yarc` mais novo vs fonte;
- limites: arquivo grande pulado sem subprocesso, binário ausente, regras ausentes;
- servidor (`tests/test_server.py`): ping, index, Host/Origin/Sec-Fetch-Site, `/scan`, upload vazio/truncado, limite de slots, disco cheio, `/open` e `/vt-scrape` com hash inválido;
- reconciliação de `stats`/`results` do scrape (`tests/test_vt_scrape.py`);
- clamd/fallback do ClamAV e execução paralela dos engines (`tests/test_scanner.py`);
- normalização do `vt_incognito.py`.

Rode também `python -m compileall -q src tests` antes de enviar.

## Variáveis de ambiente

- `HORASH_CLAMD=0`: desativa o daemon e usa `clamscan` (útil para comparar desempenho ou isolar falhas).
- `HORASH_CLAMD_PORT=33110`: muda a porta local do daemon.

## Lint

Execute `python -m ruff check src tests --select F,E9`, `node --check web/app.js` e `node --check web/hash-worker.js`. Os workflows de CI e release rodam as mesmas verificações.

## CI

`.github/workflows/ci.yml` roda em `windows-latest` a cada push/PR:

1. checkout;
2. Python 3.11 e 3.14, Node 24, dependências de teste, Chromium, lint, sintaxe JavaScript e testes PowerShell;
3. `python -m compileall -q src tests`;
4. `python -m unittest discover -s tests -v`.

## Build

### Executável Windows

```ps1
python -m pip install -r requirements/build.txt
python -m PyInstaller horash.spec --noconfirm --clean
```

Os dois instaladores usam o mesmo `dist/horash.exe`. O executável leva a interface e o backend. Os motores e os bancos ficam ao lado dele. O scrape requer Chromium compatível com a versão do Playwright. A API e o modo somente local dispensam esse download.

### Instaladores Inno Setup

Use `scripts\build_setup.bat --online` para gerar apenas a variante online. As duas usam `%LOCALAPPDATA%\Programs\horash`, separado do destino PowerShell. O build do setup requer Inno Setup 6.3+ e dados locais para a variante offline. O script de setup recompila o executável antes de criar os instaladores.

```ps1
.\scripts\build_setup.bat
```

- `horash_setup.exe`: baixa os engines sob demanda.
- `horash_setup_offline.exe`: inclui ClamAV/YARA.

Para gerar apenas o executável, use `scripts\build.bat`. O ambiente de build fica em `build/venv`. Defina `HORASH_BUILD_DIR` e `HORASH_DIST_DIR` com caminhos absolutos para separar artefatos.

Os `.exe`/setups são artefatos **locais**; as releases publicam o ZIP de código e os scripts `.ps1` (veja abaixo).

## Validação em Windows

- `python scripts/check_window.py` usa a janela WebView2 oculta e os motores reais, com um arquivo benigno gerado pelo teste. Apenas a escolha do arquivo é simulada.
- `python scripts/benchmark_hash.py` compara uma e duas vagas. A medição de memória usa `psutil` quando disponível.
- O [roteiro manual](validacao-0.4.1-beta.md) reúne os procedimentos, resultados esperados e bloqueios.

## Release

`.github/workflows/release.yml` dispara em tags `v*` (e `workflow_dispatch`):

1. roda lint, validação de sintaxe, `compileall` e a suíte de testes;
2. publica no GitHub Release somente quando a referência é uma tag `v*`:
   - `tools/install.ps1`
   - `tools/uninstall.ps1`
   - `tools/bootstrap.ps1`
   - `horash.zip` gerado do commit verificado
3. gera release notes automaticamente;
4. marca como prerelease quando a tag contém `-beta`.

Fluxo:

```ps1
$tag = "v" + (python -c "from src.version import __version__; print(__version__)")
git tag $tag
if ($LASTEXITCODE -eq 0) { git push origin $tag }
```

O job de publicação valida a versão da tag e grava o commit, a tag e o SHA-256 do ZIP em `install.ps1` antes de anexá-lo à release. O script obtido diretamente do branch continua baixando `main`. As releases anteriores mantêm o comportamento original.

## Versionamento

Defina a versão apenas em `src/version.py`. O servidor, o build e a validação da tag usam esse valor. Ao publicar, registre o estado em [funcionalidades](features.md) e no histórico.

Para ver o estado atual do checkout:

```ps1
git describe --tags --always
$tag = git describe --tags --abbrev=0
git log --oneline "$tag..HEAD"
```

## Convenções

- Python 3.11+; servidor HTTP e testes unitários básicos usam a stdlib.
- Windows é a plataforma-alvo; use caminhos e APIs compatíveis.
- Não introduza persistência (banco, `localStorage`, cookies) sem decisão explícita.
- Não adicione dependência externa na UI; nada de CDN/fontes remotas.
- O servidor continua loopback-only.
- Falha de engine deve continuar resultando em **Parcial**, nunca “Limpo”.
- O arquivo temporário do `/scan` deve continuar sendo removido no `finally`.
- O VT continua recebendo apenas o hash; não implemente upload de arquivo.

## Documentação

- `README.md` é a landing page: descrição, quick start e índice.
- `docs/usage.md`: instalação, execução, CLI e solução de problemas.
- `docs/features.md`: escopo, status, limitações e pendências.
- `docs/architecture.md`: componentes, fluxos e decisões.
- `docs/security.md`: modelo de ameaça, privacidade e fluxo de dados.
- `docs/reference/endpoints.md` e `docs/reference/engines.md`: catálogos de API e engines.
- `docs/adr/`: decisões arquiteturais no formato Status/Contexto/Decisão/Consequências.

Regras:

- Um arquivo por assunto; nomes em kebab-case.
- Links relativos entre docs; o README aponta para a fonte única.
- Atualize a documentação no mesmo PR que altera comportamento.
- **Documentação gerada:** não há arquivos gerados por build/script hoje; todos são mantidos manualmente. Se um arquivo passar a ser gerado, escreva no topo “Gerado por `<comando>`; não edite manualmente” e documente o comando neste arquivo.
- Os instaladores Inno copiam `docs/` para `{app}\docs`; mantenha os caminhos relativos válidos.
