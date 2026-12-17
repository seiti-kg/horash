# Sem rede. Com -PackagePath, exercita tambem o compilador oficial no Windows.
param([string]$PackagePath)
$ErrorActionPreference = "Stop"
$installer = Join-Path (Split-Path -Parent $PSScriptRoot) "tools\install_yara.ps1"
$parent = (Resolve-Path -LiteralPath $env:TEMP).Path
$testName = "horash-test-yara-" + [guid]::NewGuid().ToString("N")
$testDir = Join-Path $parent $testName
$installed = Join-Path $testDir "yara"
$toolsDir = Join-Path $testDir "tools"
$scriptPath = Join-Path $toolsDir "install_yara.ps1"
$original = "horash-test-previous"

function Assert-YaraPrevious {
    foreach ($path in @("yara64.exe", "rules\full.yar", "rules\full.yarc", "rules\custom.yar")) {
        if ((Get-Content -LiteralPath (Join-Path $installed $path)) -ne $original) {
            throw "Versao anterior modificada: $path"
        }
    }
    if (Get-ChildItem -LiteralPath $testDir -Force -Filter ".yara-*") {
        throw "Trava ou arquivo temporario nao removido"
    }
}

New-Item -ItemType Directory -Path $testDir | Out-Null
try {
    New-Item -ItemType Directory -Path $toolsDir, "$installed\rules" -Force | Out-Null
    Copy-Item -LiteralPath $installer -Destination $scriptPath
    foreach ($path in @("yara64.exe", "rules\full.yar", "rules\full.yarc", "rules\custom.yar")) {
        Set-Content -LiteralPath (Join-Path $installed $path) -Value $original -Encoding Ascii
    }

    $invalid = Join-Path $testDir "invalid.zip"
    Set-Content -LiteralPath $invalid -Value "invalid" -Encoding Ascii
    try {
        & $scriptPath -PackagePath $invalid -KeepRules
        throw "Arquivo sem integridade foi aceito"
    } catch {
        if ($_.Exception.Message -notlike "SHA-256 invalido*") { throw }
    }
    Assert-YaraPrevious

    # Testa a troca sem rede. Falha no segundo arquivo apos mover o primeiro.
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$null, [ref]$errors)
    if ($errors) { throw $errors }
    $publish = $ast.EndBlock.Statements | Where-Object { $_.Name -eq "Publish-YaraFiles" }
    . ([scriptblock]::Create($publish.Extent.Text))
    $candidate = Join-Path $testDir "candidate"
    $backup = Join-Path $testDir "backup"
    New-Item -ItemType Directory -Path $candidate, $backup | Out-Null
    try {
        Publish-YaraFiles $candidate $installed $backup @("yara64.exe", "rules")
        throw "Destino incorreto foi aceito"
    } catch {
        if ($_.Exception.Message -notlike "Destino inesperado*") { throw }
    }
    Assert-YaraPrevious

    Set-Content -LiteralPath "$candidate\yara64.exe" -Value "new" -Encoding Ascii
    Publish-YaraFiles $candidate $installed $backup @("yara64.exe")
    if ((Get-Content -LiteralPath "$installed\yara64.exe") -ne "new") { throw "Atualizacao falhou" }
    if ((Get-Content -LiteralPath "$backup\yara64.exe") -ne $original) { throw "Backup ausente" }

    if ($PackagePath) {
        Set-Content -LiteralPath "$installed\yara64.exe" -Value $original -Encoding Ascii
        try {
            & $scriptPath -PackagePath $PackagePath -KeepRules
            throw "Regra invalida foi aceita"
        } catch {
            if ($_.Exception.Message -notmatch "compilar|syntax error") { throw }
        }
        Assert-YaraPrevious
        Set-Content -LiteralPath "$installed\rules\full.yar" -Value "rule Tiny { condition: filesize == 3 }" -Encoding Ascii
        & $scriptPath -PackagePath $PackagePath -KeepRules
        if ((Get-Content -LiteralPath "$installed\rules\custom.yar") -ne $original) { throw "Regra personalizada removida" }
        $probe = Join-Path $testDir "test.txt"
        Set-Content -LiteralPath $probe -Value "abc" -NoNewline -Encoding Ascii
        $result = & "$installed\yara64.exe" -C "$installed\rules\full.yarc" $probe
        if ($LASTEXITCODE -ne 0 -or $result -notlike "Tiny *") { throw "Regra compilada nao funcionou" }
    }
    Write-Host "Testes do instalador YARA OK"
} finally {
    if ((Resolve-Path -LiteralPath $testDir).Path -eq (Join-Path $parent $testName)) {
        Remove-Item -LiteralPath $testDir -Recurse -Force
    }
}
