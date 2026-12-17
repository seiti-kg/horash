# ClamAV + YARA

[← Endpoints](endpoints.md) · [README](../../README.md) · [Segurança →](../security.md)

O scan local combina dois engines independentes. O veredito só é **Limpo** quando os dois concluem sem detecção; qualquer falha vira **Parcial**.

## ClamAV

- Versão fixada: **1.5.5**.
- Download: release oficial `Cisco-Talos/clamav` (fallback `clamav.net`).
- SHA-256 fixado no instalador: `90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4`.
- O checksum é validado antes de tocar na instalação existente.
- Destino: `%LOCALAPPDATA%\horash\clamav` (ou `clamav/` no checkout de dev).
- Banco: `clamav/db` (`main` e `daily` em formato `.cvd` ou `.cld`).

O scanner aceita 1.5.5 ou superior e a linha LTS 1.4 a partir de 1.4.7. Uma versão desconhecida ou anterior ao mínimo impede a análise com ClamAV e deixa a cobertura parcial. Consulte as [correções do fornecedor](https://github.com/Cisco-Talos/clamav/releases/tag/clamav-1.5.5). O bootstrap verifica o executável e atualiza a instalação gerenciada para pelo menos 1.5.5, preservando banco e configurações existentes.

### clamd (caminho rápido)

O horash mantém um `clamd` local para não recarregar o banco em cada arquivo:

- na primeira verificação, sobe `clamd.exe` com um config gerado em `clamav/horash-clamd.conf`;
- `clamdscan` reutiliza o banco em memória nas verificações seguintes;
- a primeira chamada paga a carga do banco (~10–20 s); as próximas são muito mais rápidas para arquivos pequenos;
- o daemon escuta somente em `127.0.0.1:33110`;
- o app exige uma resposta de versão compatível do daemon que iniciou. Em caso de porta ocupada, usa `clamscan`. Ao fechar, encerra somente seu próprio daemon;
- `HORASH_CLAMD=0` desativa o daemon e força `clamscan`;
- `HORASH_CLAMD_PORT` muda a porta (padrão `33110`).

O ganho maior é em lote e em arquivos pequenos/médios. Em um único arquivo muito grande, o custo de leitura/varredura ainda domina.

O painel mostra a data de modificação local de `daily.cvd` ou `daily.cld` quando disponível. Essa data não garante que o banco esteja atualizado.

Medição de referência (Windows, `README.md`): primeira verificação ~12–17 s (carga do banco); seguintes ~0,02 s. Os números variam com CPU, disco e tamanho do arquivo.

O fallback `clamscan` roda com:

- `--no-summary --stdout`;
- `--database <clamav/db>` quando o banco é encontrado;
- `--max-filesize=2000M` e `--max-scansize=2000M`;
- timeout de 600 s.

O daemon usa `MaxFileSize`/`MaxScanSize` de 2000M. Arquivos acima de **2000 MiB** são marcados como `skipped` sem chamar o subprocesso. Isso evita o comportamento do `--max-filesize`, que retornaria “OK” e esconderia a cobertura parcial.

O `scan_file` roda ClamAV e YARA em paralelo; o tempo total é aproximadamente o do engine mais lento, não a soma dos dois.

Atualizar assinaturas:

```ps1
& "$env:LOCALAPPDATA\horash\clamav\freshclam.exe" --datadir="$env:LOCALAPPDATA\horash\clamav\db"
```

O agendamento do `freshclam` é [opcional](../usage.md#agendamento-opcional-do-freshclam). Sem ele, o banco só é atualizado ao executar o comando ou o bootstrap.

## YARA

- O instalador valida o ZIP oficial do YARA 4.6.0 com SHA-256 e testa as regras antes da troca. O scanner prefere o executável oficial. Na instalação Python, se nenhum binário estiver disponível, usa `yara-python` em subprocesso com as regras fonte e o mesmo timeout. O executável empacotado exige o binário nativo. O setup offline instala motores e dados ao lado do executável.
- Destino: `%LOCALAPPDATA%\horash\yara` (ou `yara/` no checkout).
- Regras: [YARA Forge](https://github.com/YARAHQ/yara-forge), release `latest`.
- Pacotes: `core`, `extended`, `full` (`full` é o padrão).
- O instalador exige o digest SHA-256 do pacote do YARA Forge. Quando a fonte está indisponível, preserva as regras existentes ou usa o fallback local. A opção `-KeepRules` recompila o conjunto instalado para a nova versão do YARA.
- As regras são compiladas com `yarac64.exe` para `<pacote>.yarc`; o scanner usa o `.yarc` quando ele é mais novo que o `.yar`.

Arquivos:

```
yara/
├── yara64.exe          # não versionado
├── rules/
│   ├── full.yar        # não versionado
│   └── full.yarc       # não versionado
└── fallback.yar        # versionado, 11 regras de emergência
```

Ordem de resolução em `find_yara_rules()`:

1. `yara/rules/full.yar`
2. `yara/rules/extended.yar`
3. `yara/rules/core.yar`
4. `yara/rules.yar`
5. `yara/fallback.yar`
6. `rules/index.yar`
7. primeiro `.yar` encontrado recursivamente em `yara/`

Trocar o pacote:

```ps1
powershell -ExecutionPolicy Bypass -File tools/install_yara.ps1 -Package core
# core | extended | full
```

O `core` é menor e tem menos falso positivo; o `full` cobre mais famílias. As regras instaladas são ignoradas pelo Git.

Se o download falhar, `tools/fix_yara.py` grava o fallback curado em `yara/fallback.yar` e `yara/rules/curated.yar`. O fallback versionado tem **11 regras**.

## Contrato do veredito

`scan_file()` agrega os dois engines:

| Situação | `complete` | `summary` |
|---|---|---|
| ClamAV e YARA `clean` | `true` | `Limpo` |
| Qualquer engine `infected` | `true` se ambos concluíram; `false` se o outro falhou | assinatura; `(parcial)` se incompleto |
| Um engine `skipped`/`unavailable`/`error` | `false` | `Parcial` + avisos |
| Nenhum engine concluiu | `false` | `Parcial...` e `error: "Nenhum engine concluiu o scan"` |

Status possíveis por engine: `clean`, `infected`, `skipped`, `unavailable`, `error`.

- `infected` vence: uma detecção nunca é escondida por falha do outro engine.
- `warnings` lista o motivo de cada engine que não concluiu.
- O YARA roda mesmo quando o ClamAV é ignorado por tamanho.

## Verificar a instalação

Com o app aberto:

```ps1
curl.exe http://127.0.0.1:8765/health/scan   # use a porta impressa se for diferente
```

No checkout:

```ps1
python src/scanner.py
python src/scanner.py caminho\do\arquivo.bin
```

O primeiro comando imprime os caminhos encontrados; o segundo roda ClamAV + YARA e imprime o JSON agregado.

## Limitações

- Assinaturas YARA são estáticas: não desempacotam, não emulam e não executam o arquivo.
- O pacote `full` aumenta a cobertura e também o risco de falso positivo. Trate um match YARA como **suspeita**, não como veredito de antivírus.
- O banco do ClamAV pode estar desatualizado; atualize com `freshclam`.
- Os testes usam mocks e não exigem ClamAV/YARA instalados; eles cobrem o contrato de cobertura parcial, seleção de regras e limites.

Veja [limitações conhecidas](../features.md#limitações-conhecidas).
