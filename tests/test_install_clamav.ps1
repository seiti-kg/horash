# Sem rede. Para exercitar o pacote oficial, informe -PackagePath <zip-x64>.
param([string]$PackagePath)

$ErrorActionPreference = "Stop"
$installer = Join-Path (Split-Path -Parent $PSScriptRoot) "tools\install_clamav.ps1"
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($installer, [ref]$null, [ref]$errors)
if ($errors) { throw $errors }
foreach ($fn in $ast.EndBlock.Statements) {
    if ($fn -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $fn.Name -eq "Install-HorashClamRuntime") {
        . ([scriptblock]::Create($fn.Extent.Text))
    }
}

function Assert-HorashClamRuntime($Folder) {
    if ((Get-Content -LiteralPath (Join-Path $Folder "libclamav.dll")) -ne "candidate") {
        throw "O pacote candidato nao foi instalado"
    }
    if ($script:failValidation) { throw "Falha simulada" }
}

$base = (Resolve-Path -LiteralPath $env:TEMP).Path
$name = "horash-clam-test-" + [guid]::NewGuid().ToString("N")
$root = Join-Path $base $name
$target = Join-Path $root "clamav"
$localInstaller = Join-Path $root "tools\install_clamav.ps1"
$source = Join-Path $root "source"
$backup = Join-Path $root "backup"
New-Item -ItemType Directory -Path $root | Out-Null
try {
    New-Item -ItemType Directory -Path "$root\tools","$target\db",$source,$backup | Out-Null
    Copy-Item -LiteralPath $installer -Destination $localInstaller
    Set-Content -LiteralPath "$target\db\daily.cld" "daily marker"
    Set-Content -LiteralPath "$target\db\main.cvd" "main marker"
    Set-Content -LiteralPath "$target\clamd.conf" "# custom config"
    Set-Content -LiteralPath "$target\libclamav.dll" "original"
    Set-Content -LiteralPath "$source\libclamav.dll" "candidate"
    Set-Content -LiteralPath "$source\extra.dll" "candidate"

    try {
        & $localInstaller -PackagePath "$source\extra.dll" -SkipFreshclam
        throw "Pacote invalido aceito"
    } catch {
        if ($_.Exception.Message -notlike "Checksum SHA-256*") { throw }
    }

    $failValidation = $true
    try {
        Install-HorashClamRuntime $source $target $backup
        throw "Falha de validacao ignorada"
    } catch {
        if ($_.Exception.Message -ne "Falha simulada") { throw }
    }
    if ((Get-Content -LiteralPath "$target\libclamav.dll") -ne "original") { throw "Restauracao falhou" }
    if (Test-Path -LiteralPath "$target\extra.dll") { throw "Arquivo novo nao revertido" }

    $failValidation = $false
    Install-HorashClamRuntime $source $target $backup
    if ($PackagePath) {
        & $localInstaller -PackagePath $PackagePath -SkipFreshclam
        $version = & "$target\clamscan.exe" --version
        if ($LASTEXITCODE -ne 0 -or $version -notlike "ClamAV 1.5.5*") { throw "Versao inesperada" }
    }
    if ((Get-Content -LiteralPath "$target\clamd.conf") -ne "# custom config") { throw "Config substituida" }
    if ((Get-Content -LiteralPath "$target\db\daily.cld") -ne "daily marker") { throw "Banco diario perdido" }
    if ((Get-Content -LiteralPath "$target\db\main.cvd") -ne "main marker") { throw "Banco principal perdido" }
    if (Get-ChildItem -LiteralPath $root -Force -Filter ".clamav-*") { throw "Temporarios residuais" }
    Write-Host "Instalador ClamAV OK"
} finally {
    $resolved = (Resolve-Path -LiteralPath $root).Path
    if ((Split-Path -Parent $resolved) -eq $base -and (Split-Path -Leaf $resolved) -eq $name) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
