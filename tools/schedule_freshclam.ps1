# Atualizacao diaria opcional da instalacao do usuario. Sem argumentos, apenas mostra o plano.
[CmdletBinding()]
param(
    [ValidateSet("Preview", "Enable", "Disable")]
    [string]$Action = "Preview",
    [ValidatePattern('^(?:[01][0-9]|2[0-3]):[0-5][0-9]$')]
    [string]$At = "09:00"
)

$ErrorActionPreference = "Stop"
if ($env:LOCALAPPDATA -notmatch '^[a-z]:\\' -or $env:LOCALAPPDATA.Contains('%')) {
    throw "LOCALAPPDATA deve ser um caminho local absoluto."
}
$root = Join-Path $env:LOCALAPPDATA "horash"
$clamav = Join-Path $root "clamav"
$exe = Join-Path $clamav "freshclam.exe"
$config = Join-Path $clamav "freshclam.conf"
$database = Join-Path $clamav "db"
$arguments = '--config-file="{0}" --datadir="{1}" --quiet' -f $config, $database
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$sid = $identity.User.Value
$name = "horash-freshclam-$sid"
$description = "horash - freshclam diario v1 ($sid)"

if ($Action -ne "Disable") {
    foreach ($path in @($root, $clamav, $database, $exe, $config)) {
        $item = Get-Item -LiteralPath $path -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            ($item.PSIsContainer -ne ($path -in @($root, $clamav, $database)))) {
            throw "Caminho invalido para o agendamento: $path"
        }
    }
    $lines = Get-Content -LiteralPath $config
    if ($lines -match '^\s*(Example|On\w+Execute)(\s|$)' -or
        -not ($lines -match '^\s*(DatabaseMirror|PrivateMirror)\s+\S+')) {
        throw "Revise freshclam.conf. Exige um espelho ativo, sem Example nem comandos automaticos."
    }
}

if ($Action -eq "Preview") {
    [pscustomobject]@{
        TaskName = $name
        User = $identity.Name
        DailyAt = $At
        Execute = $exe
        Arguments = $arguments
        WorkingDirectory = $clamav
    }
    return
}

# Um nome igual nao basta para autorizar substituicao ou remocao.
$task = $null
try {
    $task = Get-ScheduledTask -TaskPath '\' -TaskName $name -ErrorAction Stop
} catch {
    if ($_.FullyQualifiedErrorId -notlike 'CmdletizationQuery_NotFound*') { throw }
}
if ($task) {
    $actions = @($task.Actions)
    # O Agendador pode devolver o nome da conta no lugar do SID informado.
    $owner = $task.Principal.UserId
    if ($owner -and $owner -notmatch '^S-\d-') {
        $owner = [Security.Principal.NTAccount]::new($owner).Translate([Security.Principal.SecurityIdentifier]).Value
    }
    if ($task.TaskName -ne $name -or $task.TaskPath -ne '\' -or $task.Description -ne $description -or
        $owner -ne $sid -or
        $actions.Count -ne 1 -or $actions[0].Execute -ne $exe -or
        $actions[0].Arguments -ne $arguments -or $actions[0].WorkingDirectory -ne $clamav) {
        throw "Tarefa de mesmo nome nao gerenciada pelo horash. Nada foi alterado: $name"
    }
}
if ($Action -eq "Disable") {
    if ($task) {
        Unregister-ScheduledTask -TaskName $name -TaskPath '\' -Confirm:$false
        Write-Host "[*] Agendamento removido: $name"
    }
    return
}

$time = [datetime]::ParseExact($At, 'HH:mm', [Globalization.CultureInfo]::InvariantCulture)
$trigger = New-ScheduledTaskTrigger -Daily -At $time
$principal = New-ScheduledTaskPrincipal -UserId $sid -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew `
    -RunOnlyIfNetworkAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
$params = @{
    TaskName = $name
    TaskPath = '\'
    Action = New-ScheduledTaskAction -Execute $exe -Argument $arguments -WorkingDirectory $clamav
    Principal = $principal
    Trigger = $trigger
    Settings = $settings
}
if ($task) {
    Set-ScheduledTask @params | Out-Null
} else {
    Register-ScheduledTask @params -Description $description | Out-Null
}
Write-Host "[*] FreshClam agendado para $At diariamente enquanto o usuario estiver conectado: $name"
