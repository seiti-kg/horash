# uninstall.ps1 - remove horash instalado via install.ps1
$installDir = Join-Path $env:LOCALAPPDATA "horash"
Write-Host "[*] removendo $installDir ..." -ForegroundColor Yellow
if (Test-Path -LiteralPath $installDir) {
    $resolved = (Resolve-Path -LiteralPath $installDir).Path
    if ($resolved -ne (Join-Path ([Environment]::GetFolderPath("LocalApplicationData")) "horash") -or
        ((Get-Item -LiteralPath $resolved).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Caminho de desinstalacao inesperado: $resolved"
    }
    $scheduler = Join-Path $resolved "tools\schedule_freshclam.ps1"
    if (Test-Path -LiteralPath $scheduler -PathType Leaf) {
        try {
            & $scheduler -Action Disable
        } catch {
            Write-Warning "Nao foi possivel verificar o agendamento do FreshClam. $_"
        }
    }
    Remove-Item -LiteralPath $resolved -Recurse -Force -ErrorAction Stop
    Write-Host "[*] pasta removida" -ForegroundColor Green
}
$desktop = Join-Path ([Environment]::GetFolderPath("Desktop")) "horash.lnk"
$startMenu = Join-Path ([Environment]::GetFolderPath("StartMenu")) "Programs\horash.lnk"
foreach ($lnk in @($desktop, $startMenu)) {
    if (Test-Path $lnk) { Remove-Item $lnk -Force -ErrorAction SilentlyContinue; Write-Host "[*] atalho removido: $lnk" }
}
$shimDir = Join-Path $installDir "bin"
try {
    $userPath = [Environment]::GetEnvironmentVariable("PATH", "User")
    if ($userPath -like "*$shimDir*") {
        $newPath = ($userPath -split ";" | Where-Object { $_ -ne $shimDir }) -join ";"
        [Environment]::SetEnvironmentVariable("PATH", $newPath, "User")
        Write-Host "[*] removido do PATH" -ForegroundColor Green
    }
} catch {}
Write-Host "[*] desinstalado" -ForegroundColor Cyan
