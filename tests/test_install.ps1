# Testa funcoes isoladas sem executar o instalador, baixar pacotes ou criar atalhos.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$tools = Join-Path $root "tools"
$files = @(Get-ChildItem -Path $tools -Filter "*.ps1") + @(Get-Item -LiteralPath "$root\scripts\prepare_release.ps1")
foreach ($file in $files) {
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$errors)
    if ($errors) { throw $errors }
    if ($file.Name -in @("install.ps1", "prepare_release.ps1")) {
        foreach ($fn in $ast.EndBlock.Statements) {
            if ($fn -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $fn.Name -in @("Test-RealPython", "Install-HorashDependencies", "Install-HorashApp",
                               "Expand-HorashArchive", "New-HorashReleaseInstaller")) {
                . ([scriptblock]::Create($fn.Extent.Text))
            }
        }
    }
}

function Test-HorashRelease($Work) {
    # Commit e tag de teste em um ZIP local. Nenhum comando altera o Git.
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $commit = "0123456789" * 4
    $tag = "v9.8.7-beta"
    $zip = Join-Path $Work "horash.zip"
    $installer = Join-Path $Work "install.ps1"
    $versionFile = Join-Path $Work "version.py"
    Set-Content -LiteralPath $versionFile -Encoding ASCII -Value '__version__ = "9.8.7-beta"'
    $archive = [IO.Compression.ZipFile]::Open($zip, [IO.Compression.ZipArchiveMode]::Create)
    try {
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $versionFile, "horash-$commit/src/version.py")
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, "$tools\install.ps1", "horash-$commit/tools/install.ps1")
    } finally {
        $archive.Dispose()
    }

    try {
        New-HorashReleaseInstaller "v9.8.6-beta" $commit $zip $installer
        throw "Tag divergente aceita"
    } catch {
        if ($_.Exception.Message -notlike "Tag divergente.*" -or (Test-Path -LiteralPath $installer)) { throw }
    }
    New-HorashReleaseInstaller $tag $commit $zip $installer
    $digest = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    $pinned = Get-Content -LiteralPath $installer -Raw -Encoding UTF8
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput($pinned, [ref]$null, [ref]$errors)
    if ($errors) { throw $errors }
    foreach ($value in @(
        '$revision = "' + $commit + '"'
        '$releaseTag = "' + $tag + '"'
        '$archiveSha256 = "' + $digest + '"'
    )) {
        if (-not $pinned.Contains($value)) { throw "Marcador incorreto no instalador: $value" }
    }
    $valid = Expand-HorashArchive $zip "$Work\valid" $commit $digest
    if (-not (Test-Path -LiteralPath "$($valid.FullName)\src\version.py")) { throw "Pacote valido nao extraido" }
    [IO.File]::AppendAllText($zip, "tampered")
    try {
        Expand-HorashArchive $zip "$Work\rejected" $commit $digest
        throw "ZIP adulterado aceito"
    } catch {
        if ($_.Exception.Message -notlike "SHA-256*" -or (Test-Path -LiteralPath "$Work\rejected")) { throw }
    }
}

function Invoke-TestPython {
    $global:LASTEXITCODE = 0
    if ($args -contains "--version") { return $script:version }
    if ($args -contains $script:failOn) { $global:LASTEXITCODE = 1 }
}

$version = "Python 3.9.1"
if (Test-RealPython "Invoke-TestPython") { throw "Python antigo aceito" }
$version = "Python 3.11.0"
if (-not (Test-RealPython "Invoke-TestPython")) { throw "Python valido rejeitado" }

$failOn = "-r"
try {
    Install-HorashDependencies "Invoke-TestPython" $tools
    throw "pip deveria interromper a instalacao"
} catch {
    if ($_.Exception.Message -notlike "pip install falhou*") { throw }
}
$failOn = "playwright"
if (Install-HorashDependencies "Invoke-TestPython" $tools) { throw "Chromium ausente deveria gerar instalacao parcial" }
$failOn = "none"
if (-not (Install-HorashDependencies "Invoke-TestPython" $tools)) { throw "Dependencias deveriam estar prontas" }
# Uma falha durante a preparacao do venv preserva a instalacao anterior.
$testName = "horash-rollback-" + [guid]::NewGuid().ToString("N")
$parent = (Resolve-Path -LiteralPath $env:TEMP).Path
$target = Join-Path $parent $testName
try {
    New-Item -ItemType Directory -Path "$target\.venv" -Force | Out-Null
    Set-Content -LiteralPath "$target\.venv\pyvenv.cfg" -Value "previous"
    Set-Content -LiteralPath "$target\horash.bat" -Value "original"
    $failOn = "venv"
    try {
        Install-HorashApp (Split-Path -Parent $tools) $target "Invoke-TestPython"
        throw "venv deveria falhar"
    } catch {
        if ($_.Exception.Message -notlike "Erro ao criar ambiente*") { throw }
    }
    if ((Get-Content -LiteralPath "$target\.venv\pyvenv.cfg") -ne "previous" -or
        (Get-Content -LiteralPath "$target\horash.bat") -ne "original") { throw "Rollback falhou" }
    Test-HorashRelease $target
} finally {
    if ((Resolve-Path -LiteralPath $target).Path -eq (Join-Path $parent $testName)) {
        Remove-Item -LiteralPath $target -Recurse -Force
    }
}
Write-Host "Testes do instalador OK"
