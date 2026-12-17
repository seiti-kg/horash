# Funcoes locais para exercitar o script sem acessar o Agendador ou executar o FreshClam.
$ErrorActionPreference = "Stop"
Import-Module Microsoft.PowerShell.Management, Microsoft.PowerShell.Utility
$PSModuleAutoLoadingPreference = "None"
$scheduler = Join-Path (Split-Path -Parent $PSScriptRoot) "tools\schedule_freshclam.ps1"
$fake = @{ Task = $null; Reads = 0; Writes = 0; Removes = 0 }

function Get-ScheduledTask {
    [CmdletBinding()] param($TaskName, $TaskPath)
    $fake.Reads++
    if ($TaskPath -ne '\' -or $TaskName -ne $plan.TaskName) { throw "Consulta abrangente" }
    return $fake.Task
}
function New-ScheduledTaskTrigger {
    param([switch]$Daily, [datetime]$At)
    if (-not $Daily) { throw "Frequencia inesperada" }
    return $At.ToString('HH:mm')
}
function New-ScheduledTaskAction {
    param($Execute, $Argument, $WorkingDirectory)
    return @{ Execute = $Execute; Arguments = $Argument; WorkingDirectory = $WorkingDirectory }
}
function New-ScheduledTaskPrincipal {
    param($UserId, $LogonType, $RunLevel)
    if ($LogonType -ne "Interactive" -or $RunLevel -ne "Limited") { throw "Permissoes excessivas" }
    return @{ UserId = $UserId }
}
function New-ScheduledTaskSettingsSet {
    param([switch]$StartWhenAvailable, $MultipleInstances, [switch]$RunOnlyIfNetworkAvailable, $ExecutionTimeLimit)
    if (-not $StartWhenAvailable -or $MultipleInstances -ne "IgnoreNew" -or
        -not $RunOnlyIfNetworkAvailable -or $ExecutionTimeLimit.TotalMinutes -ne 30) {
        throw "Configuracao inesperada"
    }
    return @{ Verified = $true }
}
function Register-ScheduledTask {
    [CmdletBinding()] param($TaskName, $TaskPath, $Principal, $Description, $Trigger, $Action, $Settings)
    if ($fake.Task -or -not $Settings.Verified) { throw "Substituicao inesperada" }
    $fake.Task = @{
        TaskName = $TaskName; TaskPath = $TaskPath; Description = $Description
        Principal = $Principal; Trigger = $Trigger; Actions = @($Action)
    }
    $fake.Writes++
}
function Set-ScheduledTask {
    [CmdletBinding()] param($TaskName, $TaskPath, $Principal, $Trigger, $Action, $Settings)
    if ($TaskName -ne $fake.Task.TaskName -or $TaskPath -ne '\') { throw "Atualizacao alheia" }
    $fake.Task.Trigger = $Trigger
    $fake.Writes++
}
function Unregister-ScheduledTask {
    [CmdletBinding(SupportsShouldProcess)] param($TaskName, $TaskPath)
    if ($TaskName -ne $fake.Task.TaskName -or $TaskPath -ne '\') { throw "Remocao alheia" }
    $fake.Task = $null
    $fake.Removes++
}
function Assert-HorashRefused([scriptblock]$Test, $Pattern) {
    try { & $Test } catch {
        if ($_.Exception.Message -like $Pattern) { return }
        throw
    }
    throw "Deveria falhar: $Pattern"
}

$saved = $env:LOCALAPPDATA
$parent = (Resolve-Path -LiteralPath $env:TEMP).Path
$fixture = "horash schedule " + [guid]::NewGuid().ToString('N')
$root = Join-Path $parent $fixture
try {
    $env:LOCALAPPDATA = $root
    $dir = Join-Path $root "horash\clamav"
    New-Item -ItemType Directory -Path "$dir\db" -Force | Out-Null
    Set-Content -LiteralPath "$dir\freshclam.exe" -Value "not an executable"
    $conf = Join-Path $dir "freshclam.conf"
    $mirror = "DatabaseMirror database.clamav.net"
    Set-Content -LiteralPath $conf -Value $mirror
    $plan = & $scheduler
    $expected = '--config-file="{0}\freshclam.conf" --datadir="{0}\db" --quiet' -f $dir
    if ($fake.Reads -or $fake.Writes -or $plan.DailyAt -ne "09:00" -or
        $plan.Execute -ne "$dir\freshclam.exe" -or $plan.Arguments -ne $expected) {
        throw "Previa com efeitos ou caminhos incorretos"
    }
    Assert-HorashRefused { & $scheduler -Action Enable -At "25:61" } "*At*"
    foreach ($line in @("Example", "  OnUpdateExecute unused")) {
        Set-Content -LiteralPath $conf -Value @($line, $mirror)
        Assert-HorashRefused { & $scheduler -Action Enable } "*Revise freshclam.conf*"
    }
    Set-Content -LiteralPath $conf -Value @("#Example", $mirror)
    & $scheduler -Action Enable
    & $scheduler -Action Enable -At "18:45"
    if ($fake.Writes -ne 2 -or $fake.Task.Trigger -ne "18:45" -or
        $fake.Task.Principal.UserId -ne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) {
        throw "Tarefa incorreta"
    }
    $fake.Task.Actions[0].Execute = "another.exe"
    Assert-HorashRefused { & $scheduler -Action Enable } "*nao gerenciada*"
    Assert-HorashRefused { & $scheduler -Action Disable } "*nao gerenciada*"
    if ($fake.Writes -ne 2 -or $fake.Removes) { throw "Tarefa alheia alterada" }
    $fake.Task.Actions[0].Execute = $plan.Execute
    $fake.Task.Principal.UserId = "S-1-5-18"
    Assert-HorashRefused { & $scheduler -Action Disable } "*nao gerenciada*"
    $fake.Task.Principal.UserId = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    Remove-Item -LiteralPath $conf
    & $scheduler -Action Disable
    & $scheduler -Action Disable
    if ($fake.Task -or $fake.Removes -ne 1) { throw "Remocao inesperada" }
} finally {
    $env:LOCALAPPDATA = $saved
    if ((Test-Path -LiteralPath $root) -and (Resolve-Path -LiteralPath $root).Path -eq (Join-Path $parent $fixture)) {
        Remove-Item -LiteralPath $root -Recurse -Force
    }
}
Write-Host "Testes offline do agendamento OK"
