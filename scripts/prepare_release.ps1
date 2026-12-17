# Cria os anexos locais a partir de um commit, sem publicar ou mudar o Git.
param(
    [Parameter(Mandatory)][string]$Tag,
    [string]$OutputDirectory
)
$ErrorActionPreference = "Stop"

function New-HorashReleaseInstaller($Tag, $Commit, $ArchivePath, $InstallerPath) {
    if ($Commit -cnotmatch '^[0-9a-f]{40}$') { throw "Commit de release invalido" }
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($ArchivePath)
    try {
        # A versao e o instalador devem corresponder aos bytes que serao distribuidos.
        $files = @{}
        foreach ($relative in @("src/version.py", "tools/install.ps1")) {
            $entry = $archive.GetEntry("horash-$Commit/$relative")
            if (-not $entry) { throw "Arquivo ausente no pacote: $relative" }
            $reader = [IO.StreamReader]::new($entry.Open(), [Text.Encoding]::UTF8)
            try { $files[$relative] = $reader.ReadToEnd() }
            finally { $reader.Dispose() }
        }
    } finally {
        $archive.Dispose()
    }
    if ($files["src/version.py"] -cnotmatch '(?m)^\s*__version__\s*=\s*"(\d+\.\d+\.\d+(?:-[a-z0-9.-]+)?)"\s*$') {
        throw "Versao invalida no src/version.py do pacote"
    }
    $expected = "v" + $Matches[1]
    if ($Tag -cne $expected) { throw "Tag divergente. Esperado $expected, recebido $Tag" }

    $digest = (Get-FileHash -LiteralPath $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $script = $files["tools/install.ps1"]
    $pins = @{
        '$revision = "main"' = '$revision = "' + $Commit + '"'
        '$releaseTag = ""' = '$releaseTag = "' + $Tag + '"'
        '$archiveSha256 = ""' = '$archiveSha256 = "' + $digest + '"'
    }
    foreach ($marker in $pins.Keys) {
        if ([regex]::Matches($script, [regex]::Escape($marker)).Count -ne 1) {
            throw "Marcador de release ausente ou duplicado: $marker"
        }
        $script = $script.Replace($marker, $pins[$marker])
    }
    [IO.File]::WriteAllText($InstallerPath, $script, [Text.UTF8Encoding]::new($true))
    Write-Host "[*] $Tag ($Commit) horash.zip SHA-256 $digest"
}

$root = Split-Path -Parent $PSScriptRoot
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $root "dist\release" }
$commit = git -C $root rev-parse --verify HEAD
if ($LASTEXITCODE -ne 0) { throw "Nao foi possivel resolver HEAD" }
$dir = (New-Item -ItemType Directory -Path $OutputDirectory -Force).FullName
$zip = Join-Path $dir "horash.zip"
# O commit fornece o timestamp, -0 evita variacao entre versoes de zlib.
$tz = $env:TZ
try {
    $env:TZ = "UTC"
    git -C $root -c core.autocrlf=false archive --format=zip -0 "--prefix=horash-$commit/" "--output=$zip" $commit -- src web tools docs requirements requirements.txt horash.bat README.md CHANGELOG.md LICENSE
    if ($LASTEXITCODE -ne 0) { throw "Falha ao gerar horash.zip" }
} finally {
    $env:TZ = $tz
}
New-HorashReleaseInstaller $Tag $commit $zip (Join-Path $dir "install.ps1")
