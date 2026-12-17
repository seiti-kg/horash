# install_clamav.ps1 - instala ou atualiza os executaveis sem apagar banco e configs.
# O pacote local opcional passa pela mesma verificacao do download.
param(
    [string]$PackagePath,
    [switch]$SkipFreshclam
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$clamavVersion = "1.5.5"
# Digest do asset clamav-1.5.5.win.x64.zip em Cisco-Talos/clamav, tag clamav-1.5.5.
$clamavSha256 = "90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4"
$asset = "clamav-$clamavVersion.win.x64.zip"
$urls = @(
    "https://github.com/Cisco-Talos/clamav/releases/download/clamav-$clamavVersion/$asset",
    "https://www.clamav.net/downloads/production/$asset"
)
$projectRoot = Split-Path -Parent $PSScriptRoot
$destDir = Join-Path $projectRoot "clamav"
$dbDir = Join-Path $destDir "db"

function Assert-HorashClamPackage($Path) {
    $actualHash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    if ($actualHash -ne $clamavSha256) {
        throw "Checksum SHA-256 do ClamAV nao confere (esperado $clamavSha256, obtido $actualHash)."
    }
}

function Assert-HorashClamRuntime($Folder) {
    foreach ($name in @("clamscan.exe", "clamd.exe", "clamdscan.exe", "freshclam.exe", "libclamav.dll")) {
        if (-not (Test-Path -LiteralPath (Join-Path $Folder $name) -PathType Leaf)) {
            throw "ClamAV incompleto: $name ausente."
        }
    }
    $version = & (Join-Path $Folder "clamscan.exe") --version
    if ($LASTEXITCODE -ne 0 -or ($version -split "/")[0].Trim() -ne "ClamAV $clamavVersion") {
        throw "Versao inesperada do clamscan: $version"
    }
}

function Install-HorashClamRuntime($Source, $Target, $Backup) {
    # Todos os arquivos ficam no mesmo volume. Movemos so itens do pacote.
    # O banco, os arquivos de configuracao existentes e os logs nao sao tocados.
    $items = Get-ChildItem -LiteralPath $Source -Force | Where-Object {
        $_.Extension -notin @(".pdb", ".lib") -and $_.Name -notin @("db", "include", "UserManual")
    }
    $installed = @()
    try {
        foreach ($item in $items) {
            $old = Join-Path $Target $item.Name
            if (Test-Path -LiteralPath $old) {
                Move-Item -LiteralPath $old -Destination $Backup
            }
        }
        foreach ($item in $items) {
            Move-Item -LiteralPath $item.FullName -Destination $Target
            $installed += $item.Name
        }
        Assert-HorashClamRuntime $Target
    } catch {
        $failure = $_
        foreach ($name in $installed) {
            Move-Item -LiteralPath (Join-Path $Target $name) -Destination $Source
        }
        Get-ChildItem -LiteralPath $Backup -Force | ForEach-Object {
            Move-Item -LiteralPath $_.FullName -Destination $Target
        }
        throw $failure
    }
}

Write-Host "[*] ClamAV $clamavVersion em $destDir"
$workName = ".clamav-stage-" + [guid]::NewGuid().ToString("N")
$work = Join-Path $projectRoot $workName
$backup = Join-Path $work "previous"
$lock = [IO.FileStream]::new((Join-Path $projectRoot ".clamav-install.lock"),
    [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None,
    4096, [IO.FileOptions]::DeleteOnClose)
$committed = $false
try {
    New-Item -ItemType Directory -Path $work | Out-Null
    $zip = Join-Path $work $asset
    if ($PackagePath) {
        Copy-Item -LiteralPath $PackagePath -Destination $zip
        Assert-HorashClamPackage $zip
    } else {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        foreach ($url in $urls) {
            Write-Host "[*] Baixando $url ..."
            try {
                Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing -TimeoutSec 300
                Assert-HorashClamPackage $zip
                break
            } catch {
                if ($url -eq $urls[-1]) { throw }
                Write-Warning "Falha no primeiro download. Tentando o espelho oficial. $_"
            }
        }
    }
    Write-Host "[*] SHA-256 confirmado. Extraindo pacote..."
    Expand-Archive -LiteralPath $zip -DestinationPath $work -Force
    $source = Join-Path $work "clamav-$clamavVersion.win.x64"
    Assert-HorashClamRuntime $source
    foreach ($conf in @("clamd.conf", "freshclam.conf")) {
        if (-not (Test-Path -LiteralPath (Join-Path $destDir $conf))) {
            $sample = Join-Path $source "conf_examples\$conf.sample"
            (Get-Content -LiteralPath $sample) -replace '^Example$', '#Example' |
                Set-Content -LiteralPath (Join-Path $source $conf) -Encoding ASCII
        }
    }
    New-Item -ItemType Directory -Path $backup | Out-Null
    New-Item -ItemType Directory -Path $dbDir -Force | Out-Null
    Install-HorashClamRuntime $source $destDir $backup
    $committed = $true
    Write-Host "[*] ClamAV $clamavVersion instalado."

    if (-not $SkipFreshclam) {
        try {
            & (Join-Path $destDir "freshclam.exe") --datadir="$dbDir"
            if ($LASTEXITCODE -ne 0) { throw "freshclam retornou $LASTEXITCODE" }
        } catch {
            Write-Warning "Falha ao atualizar assinaturas. Verifique o banco existente. $_"
        }
    }
    foreach ($name in @("main", "daily")) {
        if (-not ((Test-Path -LiteralPath (Join-Path $dbDir "$name.cvd") -PathType Leaf) -or
                  (Test-Path -LiteralPath (Join-Path $dbDir "$name.cld") -PathType Leaf))) {
            throw "Banco incompleto ($name). Execute $destDir\freshclam.exe --datadir=`"$dbDir`"."
        }
    }
} finally {
    $lock.Dispose()
    if (-not $committed -and (Test-Path -LiteralPath $backup) -and
        (Get-ChildItem -LiteralPath $backup -Force)) {
        Write-Warning "Restauracao incompleta. Arquivos originais preservados em $backup"
    } elseif (Test-Path -LiteralPath $work) {
        $resolved = (Resolve-Path -LiteralPath $work).Path
        if ((Split-Path -Parent $resolved) -eq $projectRoot -and (Split-Path -Leaf $resolved) -eq $workName) {
            try { Remove-Item -LiteralPath $resolved -Recurse -Force } catch { Write-Warning "Limpeza incompleta em $resolved. $_" }
        }
    }
}
