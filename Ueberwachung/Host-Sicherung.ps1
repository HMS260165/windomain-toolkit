<#
.SYNOPSIS
    Läuft auf einem Hyper-V-Host und meldet dessen Sicherungsstand (ActiveImage Protector, Veeam, Windows Server-Sicherung) an die eigenen VMs.
.DESCRIPTION
    Für Hosts außerhalb der Domäne, die das Toolkit nicht per WinRM abfragen kann. Übertragen wird über den Hyper-V-Datenaustausch
    (Schlüssel-Wert-Paar "WinDomainToolkitBackup"), in der VM lesbar unter HKLM\SOFTWARE\Microsoft\Virtual Machine\External.
    Kein Netzwerkzugriff, kein Kennwort. Die Sicherung selbst wird nur gelesen.
    https://learn.microsoft.com/windows-server/virtualization/hyper-v/integration-services-data-exchange
.PARAMETER Action
    Install = nach Programme kopieren, stündliche Aufgabe (SYSTEM) anlegen und sofort melden; Send = melden; Show = nur anzeigen; Remove = alles entfernen.
#>
[CmdletBinding()] param([ValidateSet('Install', 'Send', 'Show', 'Remove')][string]$Action = 'Show')
$ErrorActionPreference = 'Stop'
$key = 'WinDomainToolkitBackup'; $task = 'WinDomainToolkit-HostSicherung'; $ns = 'root\virtualization\v2'
$dir = Join-Path $env:ProgramFiles 'WinDomainToolkit-Host'

function Wait-HvJob($Result) {
    if ([int]$Result.ReturnValue -eq 0) { return }
    if ([int]$Result.ReturnValue -ne 4096) { throw "Hyper-V meldet Fehler $($Result.ReturnValue)" }
    $end = (Get-Date).AddSeconds(30); $j = [wmi]$Result.Job
    while ([int]$j.JobState -in 2, 3, 4 -and (Get-Date) -lt $end) { Start-Sleep -Milliseconds 200; $j = [wmi]$Result.Job }
    if ([int]$j.JobState -ne 7) { throw "Hyper-V-Auftrag nicht abgeschlossen (Status $($j.JobState)): $($j.ErrorDescription)" }
}
function Get-HvVm { @(Get-WmiObject -Namespace $ns -Class Msvm_ComputerSystem | Where-Object { [string]$_.Name -match '^[0-9A-Fa-f]{8}-([0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}$' }) }
function Test-HvItem($Vm) {
    foreach ($s in @(Get-WmiObject -Namespace $ns -Class Msvm_KvpExchangeComponentSettingData | Where-Object { [string]$_.InstanceID -like "*$($Vm.Name)*" })) {
        foreach ($x in @($s.HostExchangeItems)) { if ([string]$x -match "<VALUE>$key</VALUE>") { return $true } }
    }
    $false
}
function Get-HvGuestName($Vm) {
    # Computername in der VM, falls er vom Namen der VM abweicht
    foreach ($c in @(Get-WmiObject -Namespace $ns -Class Msvm_KvpExchangeComponent -Filter "SystemName='$($Vm.Name)'")) {
        foreach ($x in @($c.GuestIntrinsicExchangeItems)) {
            try { $d = @{}; foreach ($p in ([xml]$x).INSTANCE.PROPERTY) { $d[[string]$p.NAME] = [string]$p.VALUE }; if ($d.Name -eq 'FullyQualifiedDomainName') { return ($d.Data -split '\.')[0] } } catch { }
        }
    }
}
function Set-HvItem($Vm, [string]$Data) {
    $svc = Get-WmiObject -Namespace $ns -Class Msvm_VirtualSystemManagementService
    $it = ([wmiclass]"\\.\$($ns):Msvm_KvpExchangeDataItem").CreateInstance(); $it.Name = $key; $it.Data = $Data; $it.Source = 0
    $x = $it.PSBase.GetText(1)
    if (Test-HvItem $Vm) { Wait-HvJob $(if ($Data) { $svc.ModifyKvpItems($Vm, $x) } else { $svc.RemoveKvpItems($Vm, $x) }) }
    elseif ($Data) { Wait-HvJob $svc.AddKvpItems($Vm, $x) }
}

if (-not (Get-WmiObject -Namespace root -Class __NAMESPACE -Filter "Name='virtualization'" -ErrorAction SilentlyContinue)) { Write-Host 'Dieser Computer ist kein Hyper-V-Host. Bitte auf dem Host starten, auf dem die virtuellen Server laufen.' -ForegroundColor Yellow; exit 2 }

if ($Action -eq 'Remove') {
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    $bad = 0; foreach ($vm in Get-HvVm) { try { Set-HvItem $vm '' } catch { $bad++; Write-Warning "$($vm.ElementName): $($_.Exception.Message)" } }
    foreach ($f in 'Host-Sicherung.ps1', 'Monitoring.ps1') { Remove-Item -LiteralPath (Join-Path $dir $f) -Force -ErrorAction SilentlyContinue }
    if ((Test-Path -LiteralPath $dir) -and -not @(Get-ChildItem -LiteralPath $dir -Force).Count) { Remove-Item -LiteralPath $dir -Force }
    Write-Host "Entfernt$(if ($bad) { ", bei $bad VM(s) mit Fehlern" })."; exit [int][bool]$bad
}

# Prüfung und Bewertung stammen aus dem Toolkit (nach der Einrichtung liegt die Datei daneben)
$mon = @((Join-Path $PSScriptRoot 'Monitoring.ps1'), (Join-Path $PSScriptRoot '..\DomainUpdate\Private\Monitoring.ps1')) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $mon) { throw 'Monitoring.ps1 fehlt. Bitte das ganze Toolkit-ZIP entpacken und die CMD-Datei darin starten.' }
. $mon
function Test-DULokal { $false }

if ($Action -eq 'Install') {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    if ($PSScriptRoot -ne $dir) { Copy-Item -LiteralPath $PSCommandPath -Destination (Join-Path $dir 'Host-Sicherung.ps1') -Force; Copy-Item -LiteralPath $mon -Destination (Join-Path $dir 'Monitoring.ps1') -Force }
    Get-ChildItem -LiteralPath $dir -Filter *.ps1 | Unblock-File
    $ta = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$(Join-Path $dir 'Host-Sicherung.ps1')`" -Action Send"
    $tt = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Hours 1) -RepetitionDuration (New-TimeSpan -Days 3650)
    $ts = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $task -Action $ta -Trigger $tt -Settings $ts -User 'SYSTEM' -RunLevel Highest -Force -Description 'Meldet den Stand der Datensicherung dieses Hosts an seine virtuellen Server (WinDomain Toolkit). Entfernen: Host-Sicherung.cmd, Auswahl X.' | Out-Null
}

$data = & $script:BackupBlock
if ($Action -ne 'Send') {
    Write-Host "`nSicherung auf diesem Host:"
    Get-DUBackupFindings -Data @($data) -NoHost | Where-Object { $_.Id -ne 'B04' } | Format-List Ampel, Pruefung, Wert, Empfehlung | Out-String -Width 150 | Write-Host
    if ($data.Aip) { Write-Host "Gelesene Protokolldateien von ActiveImage Protector: $(if (@($data.Aip.LogFile).Count) { @($data.Aip.LogFile) -join ', ' } else { 'keine gefunden, ausgewertet wird nur das Windows-Ereignisprotokoll' })" }
}
$bad = 0
$rows = foreach ($vm in Get-HvVm) {
    $names = @(@([string]$vm.ElementName, [string](Get-HvGuestName $vm)) | Where-Object { $_ })
    $on = [int]$vm.EnabledState -eq 2; $state = 'nur angezeigt'
    if (-not $on) { $state = 'ausgeschaltet, übersprungen' }
    elseif ($Action -ne 'Show') { try { Set-HvItem $vm (ConvertTo-DUHostReport -HostData $data -VmName $names); $state = 'gemeldet' } catch { $bad++; $state = "Fehler: $($_.Exception.Message)" } }
    [pscustomobject]@{ VM = [string]$vm.ElementName; ImProtokollGenannt = $(if (@(Get-DUVmBackupEvent $data $names).Count) { 'ja' } else { 'nein' }); Meldung = $state }
}
if ($Action -ne 'Send') {
    $rows | Format-Table -AutoSize -Wrap | Out-String -Width 150 | Write-Host
    if ($Action -eq 'Install' -and -not $bad) { Write-Host 'Fertig. Die Aufgabe meldet ab jetzt stündlich. Danach im Toolkit bzw. Portal die Datensicherung neu prüfen.' -ForegroundColor Green }
}
exit [int][bool]$bad
