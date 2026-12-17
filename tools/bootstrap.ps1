# Mantem os motores da instalacao correspondente a esta pasta tools.
$ErrorActionPreference = "Stop"
$projectRoot = Split-Path -Parent $PSScriptRoot
$doClamav = $args -notcontains "-no-clamav"
$doYara = $args -notcontains "-no-yara"
$onlyMissing = $args -contains "-only-missing"

function Test-HorashEngineVersion($Path, [version]$Minimum) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    try {
        $text = & $Path --version | Out-String
        if ($LASTEXITCODE -ne 0 -or $text -notmatch '^(?:ClamAV )?(\d+\.\d+\.\d+)(?:/|\s|$)') {
            return $false
        }
        return ([version]$Matches[1] -ge $Minimum)
    } catch { return $false }
}

function Test-HorashDb($Dir) {
    foreach ($name in @("main", "daily")) {
        if (-not ((Test-Path -LiteralPath "$Dir\$name.cvd") -or (Test-Path -LiteralPath "$Dir\$name.cld"))) {
            return $false
        }
    }
    return $true
}

$failed = $false
if ($doClamav) {
    try {
        $clamavDir = Join-Path $projectRoot "clamav"
        $dbDir = Join-Path $clamavDir "db"
        if (-not (Test-HorashEngineVersion "$clamavDir\clamscan.exe" "1.5.5") -or
            -not (Test-Path -LiteralPath "$clamavDir\freshclam.exe")) {
            & "$PSScriptRoot\install_clamav.ps1"
        } elseif (-not $onlyMissing -or -not (Test-HorashDb $dbDir)) {
            & "$clamavDir\freshclam.exe" --datadir="$dbDir" --quiet
            if ($LASTEXITCODE -ne 0 -or -not (Test-HorashDb $dbDir)) {
                throw "Verifique o banco e execute freshclam novamente."
            }
        }
    } catch {
        Write-Warning "ClamAV: $_"
        $failed = $true
    }
}

if ($doYara) {
    try {
        $yaraDir = Join-Path $projectRoot "yara"
        $package = @("full", "extended", "core") | Where-Object {
            Test-Path -LiteralPath "$yaraDir\rules\$_.yar" -PathType Leaf
        } | Select-Object -First 1
        if (-not $package) {
            & "$PSScriptRoot\install_yara.ps1"
        } elseif (-not (Test-HorashEngineVersion "$yaraDir\yara64.exe" "4.6.0")) {
            & "$PSScriptRoot\install_yara.ps1" -Package $package -KeepRules
        }
    } catch {
        Write-Warning "YARA: $_"
        $failed = $true
    }
}
if ($failed) { throw "Bootstrap incompleto. Verifique os avisos acima." }
Write-Host "[*] Verificacao de motores concluida em $projectRoot" -ForegroundColor Green
