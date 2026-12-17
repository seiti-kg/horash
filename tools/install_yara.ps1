# install_yara.ps1 - YARA para Windows x64.
# -PackagePath reutiliza o zip oficial conferido. -KeepRules recompila o .yar existente.
param(
    [ValidateSet("core", "extended", "full")]
    [string]$Package = "full",
    [string]$PackagePath,
    [switch]$KeepRules
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$projectRoot = Split-Path -Parent $PSScriptRoot
$destDir = Join-Path $projectRoot "yara"
# Origem do SHA-256: https://api.github.com/repos/VirusTotal/yara/releases/tags/v4.6.0
$version = "4.6.0"
$downloadUrl = "https://github.com/VirusTotal/yara/releases/download/v4.6.0/yara-4.6.0-2443-win64.zip"
$expectedHash = "5e7124f173ed442458429ac0f79a4db2c024cc183c595737d477a7575d81e6dc"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Expand-CheckedYaraArchive($Archive, $Sha256, $Destination) {
    if ($Sha256 -notmatch '^[0-9a-f]{64}$' -or
        (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash -ne $Sha256) {
        throw "SHA-256 invalido para $Archive"
    }
    Expand-Archive -LiteralPath $Archive -DestinationPath $Destination
}

function Get-YaraPython {
    $venv = Join-Path $projectRoot ".venv\Scripts\python.exe"
    if (Test-Path -LiteralPath $venv) { return $venv }
    foreach ($cmd in @("python", "python3", "py")) {
        if (Get-Command $cmd -ErrorAction SilentlyContinue) {
            $info = & $cmd --version 2>&1 | Out-String
            if ($LASTEXITCODE -eq 0 -and $info -match 'Python 3\.(\d+)' -and [int]$Matches[1] -ge 11) {
                return $cmd
            }
        }
    }
    throw "Python 3.11+ necessario para o fallback"
}

function Install-YaraEngine($WorkDir, $Candidate) {
    $archive = Join-Path $WorkDir "yara.zip"
    if ($PackagePath) {
        Copy-Item -LiteralPath $PackagePath -Destination $archive
    } else {
        try {
            Invoke-WebRequest -Uri $downloadUrl -OutFile $archive -UseBasicParsing -TimeoutSec 120
        } catch {
            # O fallback so funciona no app Python. Nunca substituir um motor nativo em uso.
            if ((Test-Path -LiteralPath "$destDir\yara64.exe") -or (Test-Path -LiteralPath "$destDir\yara.exe") -or
                -not (Test-Path -LiteralPath "$projectRoot\src\main.py")) { throw }
            Write-Warning "Download indisponivel. Tentando yara-python para instalacao sem motor nativo."
            $python = Get-YaraPython
            & $python -m pip install --only-binary=:all: yara-python==4.5.4 -q | Out-Host
            if ($LASTEXITCODE -ne 0) { throw "Falha na instalacao do yara-python" }
            return $python
        }
    }
    Expand-CheckedYaraArchive $archive $expectedHash $Candidate
    foreach ($name in @("yara64.exe", "yarac64.exe")) {
        $reported = & (Join-Path $Candidate $name) --version
        if ($LASTEXITCODE -ne 0 -or $reported -ne $version) {
            throw "Versao inesperada de $name"
        }
    }
}

function Get-YaraRules($WorkDir, $RulesFile) {
    $installed = Join-Path $destDir "rules\$Package.yar"
    if ($KeepRules) {
        Copy-Item -LiteralPath $installed -Destination $RulesFile
        return
    }
    $archive = Join-Path $WorkDir "rules.zip"
    $assetName = "yara-forge-rules-$Package.zip"
    try {
        $release = Invoke-RestMethod -Uri "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest" -Headers @{ "User-Agent" = "horash-installer" } -TimeoutSec 30
        $asset = $release.assets | Where-Object { $_.name -eq $assetName } | Select-Object -First 1
        if (-not $asset -or $asset.digest -notmatch '^sha256:[a-f0-9]{64}$') { throw "Pacote sem SHA-256" }
        $url = "https://github.com/YARAHQ/yara-forge/releases/download/$($release.tag_name)/$assetName"
        Invoke-WebRequest -Uri $url -OutFile $archive -UseBasicParsing -TimeoutSec 120
    } catch {
        if (Test-Path -LiteralPath $installed) {
            Write-Warning "YARA Forge indisponivel. Recompilando as regras $Package anteriores."
            Copy-Item -LiteralPath $installed -Destination $RulesFile
            return
        }
        if (Test-Path -Path "$destDir\rules\*.yar") { throw }
        Write-Warning "YARA Forge indisponivel. Apenas regras de fallback."
        if (Test-Path -LiteralPath "$destDir\fallback.yar") {
            Copy-Item -LiteralPath "$destDir\fallback.yar" -Destination "$WorkDir\yara\fallback.yar"
        } else {
            $python = Get-YaraPython
            Push-Location -LiteralPath $WorkDir
            try {
                & $python (Join-Path $PSScriptRoot "fix_yara.py") | Out-Host
                if ($LASTEXITCODE -ne 0) { throw "Falha ao gerar fallback.yar" }
            } finally {
                Pop-Location
            }
        }
        return
    }
    $unpacked = Join-Path $WorkDir "forge"
    Expand-CheckedYaraArchive $archive ($asset.digest -replace '^sha256:', '') $unpacked
    $rule = Get-ChildItem -LiteralPath $unpacked -File -Recurse -Filter "yara-rules-$Package.yar" | Select-Object -First 1
    if (-not $rule) { throw "Pacote YARA Forge sem regras $Package" }
    Copy-Item -LiteralPath $rule.FullName -Destination $RulesFile
}

function Test-YaraRules($Candidate, $RulesFile, $Python, $Probe) {
    if ((Get-Item -LiteralPath $RulesFile).Length -eq 0) { throw "Regras vazias" }
    if ($Python) {
        & $Python -P -c "import sys, yara; yara.compile(filepath=sys.argv[1]).match(filepath=sys.argv[2])" $RulesFile $Probe
        if ($LASTEXITCODE -ne 0) { throw "Falha ao validar as regras com yara-python" }
        return
    }
    $compiled = [IO.Path]::ChangeExtension($RulesFile, ".yarc")
    & (Join-Path $Candidate "yarac64.exe") -w $RulesFile $compiled
    if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $compiled -PathType Leaf)) { throw "Falha ao compilar $RulesFile" }
    & (Join-Path $Candidate "yara64.exe") -C $compiled $Probe | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Falha ao testar as regras compiladas" }
}

function Publish-YaraFiles($Candidate, $Destination, $Backup, $ManagedFiles) {
    # Todas as movimentacoes sao de arquivos individuais no mesmo volume.
    $replaced = @()
    $published = @()
    try {
        foreach ($relative in $ManagedFiles) {
            $previous = Join-Path $Destination $relative
            if (Test-Path -LiteralPath $previous -PathType Container) { throw "Destino inesperado: $previous" }
            if (Test-Path -LiteralPath $previous -PathType Leaf) {
                Move-Item -LiteralPath $previous -Destination (Join-Path $Backup $relative)
                $replaced += $relative
            }
        }
        foreach ($relative in $ManagedFiles) {
            $source = Join-Path $Candidate $relative
            if (Test-Path -LiteralPath $source -PathType Leaf) {
                Move-Item -LiteralPath $source -Destination (Join-Path $Destination $relative)
                $published += $relative
            }
        }
    } catch {
        foreach ($relative in $published) {
            Remove-Item -LiteralPath (Join-Path $Destination $relative) -Force
        }
        foreach ($relative in $replaced) {
            Move-Item -LiteralPath (Join-Path $Backup $relative) -Destination (Join-Path $Destination $relative)
        }
        throw
    }
}

$runId = [guid]::NewGuid().ToString("N")
$work = Join-Path $projectRoot ".yara-stage-$runId"
$candidate = Join-Path $work "yara"
$backup = Join-Path $work "backup"
$lock = [IO.FileStream]::new((Join-Path $projectRoot ".yara-install.lock"),
    [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 1, [IO.FileOptions]::DeleteOnClose)
$published = $false
try {
    New-Item -ItemType Directory -Path $work | Out-Null
    $python = Install-YaraEngine $work $candidate
    New-Item -ItemType Directory -Path "$candidate\rules", "$backup\rules" -Force | Out-Null
    $sourceRules = Join-Path $candidate "rules\$Package.yar"
    Get-YaraRules $work $sourceRules
    $managed = @("yara64.exe", "yarac64.exe", "yara.exe", "yarac.exe", "yara64.bat",
                 "fallback.yarc", "rules\full.yarc", "rules\extended.yarc", "rules\core.yarc")
    if (-not (Test-Path -LiteralPath $sourceRules)) {
        $sourceRules = Join-Path $candidate "fallback.yar"
        $managed += "fallback.yar"
    } else {
        $packages = if ($KeepRules) { @($Package) } else { @("full", "extended", "core") }
        foreach ($name in $packages) {
            $managed += "rules\$name.yar"
        }
    }
    $probe = Join-Path $work "probe.txt"
    Set-Content -LiteralPath $probe -Value "horash" -Encoding Ascii
    Test-YaraRules $candidate $sourceRules $python $probe
    New-Item -ItemType Directory -Path "$destDir\rules" -Force | Out-Null
    Publish-YaraFiles $candidate $destDir $backup $managed
    $published = $true
    if ($python) { Write-Host "[*] yara-python validado" }
    else { Write-Host "[*] YARA $version validado e instalado em $destDir" }
} finally {
    $lock.Dispose()
    if (-not $published -and (Test-Path -LiteralPath $backup) -and
        (Get-ChildItem -LiteralPath $backup -File -Recurse | Select-Object -First 1)) {
        Write-Warning "Recuperacao incompleta. Versao anterior preservada em $backup"
    } elseif ((Test-Path -LiteralPath $work) -and
        (Resolve-Path -LiteralPath $work).Path -eq (Join-Path $projectRoot ".yara-stage-$runId")) {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
