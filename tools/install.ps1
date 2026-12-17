# install.ps1 - instalador horash via irm (sem .exe, sem SAC block)
# uso: powershell -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/seiti-kg/horash/main/tools/install.ps1 | iex"
# ou:  irm https://raw.githubusercontent.com/seiti-kg/horash/main/tools/install.ps1 | iex

$ErrorActionPreference = "Stop"
$repo = "seiti-kg/horash"
$revision = "main"
$releaseTag = ""
$archiveSha256 = ""
$installDir = "$env:LOCALAPPDATA\horash"
if ($revision -eq "main") {
    $zipUrl = "https://github.com/$repo/archive/$revision.zip"
} else {
    $zipUrl = "https://github.com/$repo/releases/download/$releaseTag/horash.zip"
    Write-Host "[*] release $releaseTag, commit $revision"
}
$runId = [guid]::NewGuid().ToString("N")
$tmpZip = Join-Path $env:TEMP "horash-$runId.zip"
$tmpExtract = Join-Path $env:TEMP "horash-extract-$runId"

Write-Host "[*] horash - instalador" -ForegroundColor Cyan
Write-Host "[*] destino: $installDir"

# 1. verifica python (ignora alias da Store que só abre a loja)
function Test-RealPython($cmd) {
    try {
        $out = & $cmd --version 2>&1 | Out-String
        if ($LASTEXITCODE -eq 0 -and $out -match "Python 3\.(\d+)" -and [int]$Matches[1] -ge 11) { return $out.Trim() }
        return $null
    } catch { return $null }
}
$python = $null
$pythonVer = $null
foreach ($cmd in @("python", "python3", "py")) {
    $v = Test-RealPython $cmd
    if ($v) { $python = $cmd; $pythonVer = $v; Write-Host "[*] python encontrado: $v ($cmd)" -ForegroundColor Green; break }
    # se `where` aponta para WindowsApps\python.exe é alias, ignora
    try {
        $where = & where.exe $cmd 2>&1 | Out-String
        if ($where -match "WindowsApps") { continue }
    } catch {}
}
if (-not $python) {
    Write-Host "[!] python nao encontrado (só alias da Store), instalando..." -ForegroundColor Yellow
    $installed = $false
    # tenta winget
    try {
        if (Get-Command winget -ErrorAction SilentlyContinue) {
            Write-Host "[*] tentando winget..."
            winget install --id Python.Python.3.14 -e --silent --accept-package-agreements --accept-source-agreements --source winget
            Start-Sleep -Seconds 5
            # atualiza PATH da sessao
            $env:PATH = [Environment]::GetEnvironmentVariable("PATH","Machine") + ";" + [Environment]::GetEnvironmentVariable("PATH","User")
            $v = Test-RealPython "python"
            if ($v) { $python = "python"; $installed = $true; Write-Host "[*] python instalado via winget: $v" -ForegroundColor Green }
        }
    } catch { Write-Host "[!] winget falhou: $($_.Exception.Message)" -ForegroundColor Yellow }
    if (-not $installed) {
        Write-Host "[!] nao foi possivel instalar python automaticamente" -ForegroundColor Red
        Write-Host "    instale manualmente e rode novamente:" -ForegroundColor Yellow
        Write-Host "    https://apps.microsoft.com/detail/9NRWMJP3717K  (1 clique, recomendado)" -ForegroundColor Yellow
        Write-Host "    ou https://www.python.org/downloads/" -ForegroundColor Yellow
        if ($revision -eq "main") {
            Write-Host "    depois: irm https://raw.githubusercontent.com/$repo/$revision/tools/install.ps1 | iex"
        } else {
            Write-Host "    depois execute novamente o instalador da release $releaseTag"
        }
        throw "Python 3.11+ necessario"
    }
}

# 2. Somente o canal main usa o archive mutavel do GitHub.
function Expand-HorashArchive($Archive, $Destination, $Revision, $ExpectedSha256) {
    if ($Revision -ne "main") {
        if ($Revision -notmatch '^[0-9a-f]{40}$' -or $ExpectedSha256 -notmatch '^[0-9a-f]{64}$' -or
            (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash -ne $ExpectedSha256) {
            throw "SHA-256 ou commit invalido para horash.zip. Instalacao cancelada antes da extracao."
        }
    }
    Expand-Archive -LiteralPath $Archive -DestinationPath $Destination
    $folders = @(Get-ChildItem -LiteralPath $Destination -Directory)
    if ($folders.Count -ne 1 -or ($Revision -ne "main" -and $folders[0].Name -ne "horash-$Revision")) {
        throw "Pasta raiz do pacote inesperada"
    }
    return $folders[0]
}

Write-Host "[*] baixando $zipUrl ..."
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
try {
    if ((Test-Path -LiteralPath $tmpZip) -or (Test-Path -LiteralPath $tmpExtract)) { throw "Pasta temporaria ocupada" }
    Invoke-WebRequest -Uri $zipUrl -OutFile $tmpZip -UseBasicParsing -TimeoutSec 60
    if (-not (Test-Path $tmpZip) -or ((Get-Item $tmpZip).Length -lt 10000)) { throw "zip vazio" }
    Write-Host "[*] baixado $([math]::Round((Get-Item $tmpZip).Length/1KB,1)) KB"
    $src = Expand-HorashArchive $tmpZip $tmpExtract $revision $archiveSha256
    Write-Host "[*] extraido para $($src.FullName)"
} catch {
    Write-Host "[!] falha ao baixar: $($_.Exception.Message)" -ForegroundColor Red
    throw
}

function Install-HorashDependencies($python, $installDir) {
    Write-Host "[*] instalando dependencias python..."
    & $python -m pip install -q -r (Join-Path $installDir "requirements.txt") | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "pip install falhou ($LASTEXITCODE)" }
    Write-Host "[*] dependencias ok" -ForegroundColor Green
    try {
        Write-Host "[*] instalando browsers playwright..."
        & $python -m playwright install chromium | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "Chromium indisponivel ($LASTEXITCODE)" }
        Write-Host "[*] playwright ok" -ForegroundColor Green
        return $true
    } catch {
        Write-Warning "playwright install falhou (vt scrape sem browser): $_"
        return $false
    }
}

# Prepara o aplicativo e preserva a versao anterior ate o teste de importacao.
function Install-HorashApp($source, $target, $basePython) {
    $source = (Resolve-Path -LiteralPath $source).Path
    New-Item -ItemType Directory -Path $target -Force | Out-Null
    $target = (Resolve-Path -LiteralPath $target).Path
    if ($target -eq $source) { throw "Origem igual ao destino" }
    $managed = @("src", "web", "tools", "docs", "requirements", "requirements.txt",
                 "horash.bat", "README.md", "CHANGELOG.md", "LICENSE")
    foreach ($name in $managed) {
        if (-not (Test-Path -LiteralPath (Join-Path $source $name))) { throw "Fonte incompleta: $name" }
    }
    $lock = [IO.FileStream]::new((Join-Path $target ".install.lock"),
        [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None,
        4096, [IO.FileOptions]::DeleteOnClose)
    $stage = Join-Path $target (".update-" + [guid]::NewGuid().ToString("N"))
    $previous = Join-Path $stage "previous"
    $newFiles = Join-Path $stage "new"
    $installed = @()
    $committed = $false
    try {
        New-Item -ItemType Directory -Path $newFiles, $previous -Force | Out-Null
        foreach ($name in $managed) {
            Copy-Item -LiteralPath (Join-Path $source $name) -Destination $newFiles -Recurse -Exclude "__pycache__"
        }
        # Criar o venv no caminho definitivo. Os scripts de entrada gravam esse caminho.
        $venv = Join-Path $target ".venv"
        if (Test-Path -LiteralPath $venv) {
            if (-not (Test-Path -LiteralPath "$venv\pyvenv.cfg")) { throw "Pasta .venv desconhecida" }
            Move-Item -LiteralPath $venv -Destination $previous
        }
        $installed += ".venv"
        & $basePython -m venv $venv
        if ($LASTEXITCODE) { throw "Erro ao criar ambiente Python" }
        $runtime = Join-Path $venv "Scripts\python.exe"
        $browserOk = Install-HorashDependencies $runtime $newFiles
        & $runtime -I -c "import sys,webview; sys.path.insert(0,sys.argv[1]); import scanner,server,vt_scrape" "$newFiles\src" | Out-Host
        if ($LASTEXITCODE) { throw "Falha ao validar dependencias" }
        foreach ($name in $managed) {
            $path = Join-Path $target $name
            if (Test-Path -LiteralPath $path) { Move-Item -LiteralPath $path -Destination $previous }
            Move-Item -LiteralPath (Join-Path $newFiles $name) -Destination $target
            $installed += $name
        }
        $committed = $true
        return $browserOk
    } catch {
        $failure = $_
        foreach ($name in $installed) {
            $path = Join-Path $target $name
            if (Test-Path -LiteralPath $path) { Move-Item -LiteralPath $path -Destination $newFiles }
        }
        if (Test-Path -LiteralPath $previous) {
            Get-ChildItem -LiteralPath $previous -Force | ForEach-Object {
                Move-Item -LiteralPath $_.FullName -Destination $target
            }
        }
        throw $failure
    } finally {
        $lock.Dispose()
        if (-not $committed -and (Test-Path -LiteralPath $previous) -and
            (Get-ChildItem -LiteralPath $previous -Force)) {
            Write-Warning "Recuperacao incompleta. Dados originais em $previous"
        } elseif ((Test-Path -LiteralPath $stage) -and
                  (Resolve-Path -LiteralPath $stage).Path -eq $stage -and
                  (Split-Path -Parent $stage) -eq $target) {
            Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction Continue
        }
    }
}

$incomplete = -not (Install-HorashApp $src.FullName $installDir $python)
$python = Join-Path $installDir ".venv\Scripts\python.exe"
$bootstrap = Join-Path $installDir "tools\bootstrap.ps1"
powershell -NoProfile -ExecutionPolicy Bypass -File $bootstrap -only-missing
if ($LASTEXITCODE -ne 0) { $incomplete = $true }

# 6. cria atalho na area de trabalho e menu iniciar
$desktop = [Environment]::GetFolderPath("Desktop")
$startMenu = Join-Path ([Environment]::GetFolderPath("StartMenu")) "Programs\horash.lnk"
$targetBat = Join-Path $installDir "horash.bat"
$icon = Join-Path $installDir "web\favicon.ico"
try {
    $ws = New-Object -ComObject WScript.Shell
    foreach ($lnkPath in @((Join-Path $desktop "horash.lnk"), $startMenu)) {
        $dir = Split-Path $lnkPath -Parent
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $lnk = $ws.CreateShortcut($lnkPath)
        $lnk.TargetPath = $targetBat
        $lnk.WorkingDirectory = $installDir
        if (Test-Path $icon) { $lnk.IconLocation = $icon }
        $lnk.Description = "horash - triage local"
        $lnk.Save()
        Write-Host "[*] atalho criado: $lnkPath" -ForegroundColor Green
    }
} catch {
    Write-Host "[!] falha ao criar atalho: $($_.Exception.Message)" -ForegroundColor Yellow
}

# 7. cria comando horash no PATH (opcional, via shims)
$shimDir = Join-Path $installDir "bin"
New-Item -ItemType Directory -Force -Path $shimDir | Out-Null
$shim = Join-Path $shimDir "horash.cmd"
"@echo off`ncall `"$targetBat`" %*" | Set-Content $shim -Encoding ASCII
# adiciona ao PATH do usuario se nao tiver
try {
    $userPath = [Environment]::GetEnvironmentVariable("PATH", "User")
    if ($userPath -notlike "*$shimDir*") {
        [Environment]::SetEnvironmentVariable("PATH", "$userPath;$shimDir", "User")
        Write-Host "[*] adicionado ao PATH: $shimDir (reinicie terminal)" -ForegroundColor Green
    }
} catch {}

# limpeza
Remove-Item -LiteralPath $tmpZip -Force -ErrorAction SilentlyContinue
if ((Resolve-Path -LiteralPath $tmpExtract).Path -eq (Join-Path $env:TEMP "horash-extract-$runId")) {
    Remove-Item -LiteralPath $tmpExtract -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ""
Push-Location $installDir
try {
    & $python -c "import sys; sys.path.insert(0, 'src'); import scanner; h = scanner.check_scanners(); sys.exit(0 if h['clamav_available'] and h['clamav_daily_mtime'] and h['yara_available'] and h['yara_rules_available'] else 1)"
    if ($LASTEXITCODE -ne 0) { $incomplete = $true }
} finally {
    Pop-Location
}
if ($incomplete) {
    Write-Warning "Instalacao parcial em $installDir. Verifique Chromium, ClamAV e YARA."
} else {
    Write-Host "[*] instalado com sucesso em $installDir" -ForegroundColor Cyan
}
Write-Host "[*] para iniciar: horash (no terminal) ou duplo clique no atalho" -ForegroundColor Cyan
Write-Host "[*] para desinstalar: powershell -ExecutionPolicy Bypass -File $installDir\tools\uninstall.ps1" -ForegroundColor Gray

# pergunta se quer iniciar agora
$run = Read-Host "iniciar horash agora? (s/n)"
if ($run -eq "s" -or $run -eq "S") {
    Start-Process $targetBat -WorkingDirectory $installDir
}
