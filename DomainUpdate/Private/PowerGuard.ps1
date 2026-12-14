# =============================================================================
# Schutz vor Herunterfahren/Neustart während einer Installation (ab v5.0.6)
# =============================================================================
# Jeder Neustart bzw. jedes Herunterfahren, das DomainUpdate auslöst, läuft über Reboot.ps1 auf dem Ziel:
#   1. Läuft eine Installation (DomainUpdate-Worker, Windows Update, MSI, wusa, winget, choco,
#      Funktionsupdate, aktiver TiWorker)? -> warten (alle 30 s prüfen, max. MaxWaitMinutes).
#      Standard (Reboot.MaxBusyWaitMinutes = 0): ohne Zeitlimit, bis die Installation durch ist.
#      Mit Limit: läuft danach immer noch etwas, wird NICHT heruntergefahren, Grund ins reboot.log.
#      Das Warten wird gemeldet: reboot.log/GUI (Neustartplan "wartet auf Installation") und einmal
#      als Hinweis an angemeldete Benutzer. Abbrechen jederzeit: GUI "Geplante oder wartende Neustarts abbrechen"
#      (Clear-DURebootSchedule beendet auch die wartende Aufgabe).
#   2. Frei: shutdown.exe mit Vorwarnung auslösen.
#   3. Während der Vorwarnung alle 15 s prüfen. Startet eine Installation, wird der Countdown mit
#      shutdown /a angehalten und nach Ende der Installation neu ausgelöst (max. 10 Mal).
# Reboot.ps1 läuft als SYSTEM-Aufgabe (DomainUpdate-PowerNow bzw. DomainUpdate-Reboot[Recurring]),
# damit die WinRM-Sitzung nicht warten muss. Ergebnis: <WorkDir>\reboot.log (GUI: Neustartplan).

$script:DUPowerGuardScript = @'
param([string]$ConfigFile = 'reboot.json', [switch]$CheckOnly)
# DU-POWERGUARD-VERSION: 1.0
$ErrorActionPreference = 'Continue'

function Test-GPending {
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
}

function Get-GBusy {
    # Liefert die Gründe, warum gerade nicht heruntergefahren werden darf (leer = frei)
    $r = New-Object System.Collections.Generic.List[string]
    $m = $null
    try { if ([System.Threading.Mutex]::TryOpenExisting('Global\DomainUpdateWorker', [ref]$m)) { $r.Add('DomainUpdate-Worker läuft'); $m.Dispose() } } catch { }
    try { if ((New-Object -ComObject Microsoft.Update.Installer).IsBusy) { $r.Add('Windows Update installiert') } } catch { }
    $p = @(Get-Process -Name wusa, winget, AppInstallerCLI, choco, SetupHost -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ProcessName -Unique)
    foreach ($t in @($p | ForEach-Object { switch ($_) { 'wusa' { 'wusa (Update-Paket)' } 'SetupHost' { 'Funktionsupdate (SetupHost)' } 'choco' { 'Chocolatey' } default { 'winget' } } } | Select-Object -Unique)) {
        $r.Add($t)
    }
    $msi = @(try { Get-CimInstance Win32_Process -Filter "Name='msiexec.exe'" -ErrorAction SilentlyContinue |
             Where-Object { $_.CommandLine -match '(?i)\s[/-](i|x|p|package|uninstall|update)\b' } } catch { })
    if ($msi) { $r.Add('MSI-Installation') }
    # TiWorker zählt nur, wenn er arbeitet (CPU), nicht wenn er nach einem Scan untätig wartet
    $ti = @(Get-Process -Name TiWorker -ErrorAction SilentlyContinue)
    if ($ti) {
        $c1 = ($ti | Measure-Object CPU -Sum).Sum
        Start-Sleep -Seconds 5
        $c2 = (@(Get-Process -Name TiWorker -ErrorAction SilentlyContinue) | Measure-Object CPU -Sum).Sum
        if (($c2 - $c1) -ge 1) { $r.Add('Windows-Komponenten werden installiert (TiWorker aktiv)') }
    }
    $r.ToArray()
}

if ($CheckOnly) { return [pscustomobject]@{ Busy = (@(Get-GBusy) -join ', '); Pending = [bool](Test-GPending) } }

$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$cfg = Get-Content (Join-Path $dir $ConfigFile) -Raw -Encoding UTF8 | ConvertFrom-Json
$log = Join-Path $dir 'reboot.log'
function Write-GLog([string]$t) { Add-Content -Path $log -Value "$(Get-Date -Format s) $t" -Encoding UTF8 }

$what = if ($cfg.Action -eq 'Shutdown') { 'Herunterfahren' } else { 'Neustart' }
$src = if ($cfg.Source) { " ($($cfg.Source))" } else { '' }
if ($cfg.OnlyIfRequired -and -not (Test-GPending)) { Write-GLog "$what$src entfällt: kein Neustart ausstehend."; exit 0 }

$maxWait = if ($null -ne $cfg.MaxWaitMinutes) { [int]$cfg.MaxWaitMinutes } else { 0 }   # 0 = warten, bis die Installation durch ist
$warn = [int]$cfg.WarnMinutes
$reason = if ($cfg.Reason) { [string]$cfg.Reason } else { 'p:2:17' }
$sw = if ($cfg.Action -eq 'Shutdown') { '/s' } else { '/r' }
$aborts = 0
$deadline = if ($maxWait -gt 0) { (Get-Date).AddMinutes($maxWait) } else { [datetime]::MaxValue }
$told = $false
function Send-GUserNote([string]$t) {
    # Hinweis an alle angemeldeten Benutzer (msg.exe; fehlt es, z. B. Home-Edition, nur Protokoll)
    try { $exe = Join-Path $env:windir 'System32\msg.exe'; if (Test-Path $exe) { & $exe '*' '/TIME:600' $t 2>&1 | Out-Null } } catch { }
}

while ($true) {
    # 1. warten, bis keine Installation mehr läuft
    $first = $true
    while ($true) {
        $b = @(Get-GBusy)
        if (-not $b) { break }
        if ($first) {
            $lim = if ($maxWait -gt 0) { "höchstens bis $($deadline.ToString('HH:mm')) Uhr" } else { 'bis sie abgeschlossen ist' }
            Write-GLog "WARTET: $what$src wartet auf laufende Installation ($($b -join ', ')), $lim. Abbrechen: GUI Neustart / Herunterfahren > Geplante oder wartende Neustarts abbrechen (Clear-DURebootSchedule)."
            if (-not $told) { Send-GUserNote "Ein $what wurde angefordert. Er wartet, bis die laufende Installation abgeschlossen ist, und wird dann mit Vorwarnung ausgeführt."; $told = $true }
            $first = $false
        }
        if ((Get-Date) -ge $deadline) {
            Write-GLog "$what$src NICHT ausgeführt: nach $maxWait min läuft noch eine Installation ($($b -join ', ')). Bitte später erneut auslösen."
            exit 2
        }
        Start-Sleep -Seconds 30
    }
    if (-not $first) { Write-GLog "Installation beendet, $what$src wird jetzt ausgelöst." }

    # 2. auslösen
    $msg = try { ([string]$cfg.Message) -f $warn } catch { [string]$cfg.Message }
    $a = @($sw, '/t', ($warn * 60), '/d', $reason)
    if ($warn -gt 0 -and $msg) { $a += @('/c', $msg) }
    if ($warn -eq 0 -and $cfg.ForceApps) { $a += '/f' }
    & shutdown.exe @a 2>&1 | Out-Null
    $code = $LASTEXITCODE
    if ($code -eq 1190) {
        # es läuft schon ein Countdown (z. B. von einem früheren Befehl): ersetzen
        & shutdown.exe /a 2>&1 | Out-Null
        & shutdown.exe @a 2>&1 | Out-Null
        $code = $LASTEXITCODE
    }
    if ($code -ne 0) { Write-GLog "$what$src fehlgeschlagen: shutdown.exe Code $code."; exit 1 }
    Write-GLog "$what$src ausgelöst (Vorwarnung $warn min, keine Installation aktiv)."
    if ($warn -le 0) { exit 0 }

    # 3. Vorwarnzeit überwachen: startet eine Installation, Countdown abbrechen
    $end = (Get-Date).AddSeconds($warn * 60 - 20)
    $hit = $null
    while ((Get-Date) -lt $end) {
        Start-Sleep -Seconds 15
        $b = @(Get-GBusy)
        if ($b) { $hit = $b; break }
    }
    if (-not $hit) { exit 0 }
    & shutdown.exe /a 2>&1 | Out-Null
    $aborts++
    if ($aborts -ge 10) {
        Write-GLog "$what$src abgebrochen: während der Vorwarnung startete zum $aborts. Mal eine Installation ($($hit -join ', ')). NICHT ausgeführt, bitte später erneut auslösen."
        exit 2
    }
    Write-GLog "$what$src angehalten: während der Vorwarnung startete eine Installation ($($hit -join ', ')). Wird nach deren Ende neu ausgelöst."
    if ($maxWait -gt 0) { $deadline = (Get-Date).AddMinutes($maxWait) }
}
'@

# Startet die Schutz-Aufgabe auf dem Ziel (läuft remote per Invoke-DUOnTargets). Kehrt sofort zurück.
$script:PowerStartBlock = {
    param([string]$Mode, [int]$WarnMinutes, [string]$Message, [int]$MaxWaitMinutes, [string]$WorkDir,
          [string]$GuardScript, [string]$Source, [string]$Reason, [bool]$OnlyIfRequired)
    $ErrorActionPreference = 'Stop'
    if (-not $WorkDir) { $WorkDir = 'C:\ProgramData\DomainUpdate' }
    if (-not $GuardScript) { throw 'Interner Fehler: Schutzskript fehlt.' }
    New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
    $gs = Join-Path $WorkDir 'Reboot.ps1'
    [IO.File]::WriteAllText($gs, $GuardScript, (New-Object Text.UTF8Encoding($true)))
    if (-not $Message) { $Message = 'Der Computer wird vom Administrator in {0} Minute(n) neu gestartet bzw. heruntergefahren. Bitte Arbeit speichern.' }
    $cfgName = 'power-now.json'
    $o = [ordered]@{ Action = $Mode; WarnMinutes = $WarnMinutes; Message = $Message; OnlyIfRequired = $OnlyIfRequired
                     MaxWaitMinutes = $MaxWaitMinutes; Source = $Source; Reason = $Reason; ForceApps = ($WarnMinutes -eq 0) }
    [IO.File]::WriteAllText((Join-Path $WorkDir $cfgName), ($o | ConvertTo-Json), (New-Object Text.UTF8Encoding($true)))
    # aktueller Zustand für die Rückmeldung
    $now = try { & ([scriptblock]::Create($GuardScript)) -CheckOnly } catch { $null }
    $user = try { (Get-CimInstance Win32_ComputerSystem).UserName } catch { '' }
    $tn = 'DomainUpdate-PowerNow'
    $old = Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue
    if ($old -and $old.State -eq 'Running') { Stop-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue }
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$gs`" -ConfigFile $cfgName"
    $pri = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 24) -MultipleInstances IgnoreNew
    $what = if ($Mode -eq 'Shutdown') { 'Herunterfahren' } else { 'Neustart' }
    Register-ScheduledTask -TaskName $tn -Action $act -Principal $pri -Settings $set -Force `
        -Description "DomainUpdate: $what$(if ($Source) { " ($Source)" }) - wartet auf laufende Installationen$(if ($MaxWaitMinutes -gt 0) { " (max. $MaxWaitMinutes min)" })" | Out-Null
    Start-ScheduledTask -TaskName $tn
    [pscustomobject]@{ Done = $true; Busy = $(if ($now) { [string]$now.Busy } else { '' }); Pending = $(if ($now) { [bool]$now.Pending } else { $false }); User = $user }
}

function Get-DUPowerWaitMinutes {
    # Höchstwartezeit auf laufende Installationen vor Neustart/Herunterfahren (Config Reboot.MaxBusyWaitMinutes,
    # Standard 0 = warten, bis die Installation durch ist)
    param([hashtable]$Config)
    if ($Config -and $Config.Reboot -and $null -ne $Config.Reboot.MaxBusyWaitMinutes) { return [int]$Config.Reboot.MaxBusyWaitMinutes }
    0
}

function Start-DUGuardedPower {
    <#
    .SYNOPSIS  Löst auf den Zielen Neustart/Herunterfahren aus - erst wenn keine Installation mehr läuft.
               Ergebnis je Computer: Ok, Busy (was gerade läuft, dann wird gewartet), User.
    #>
    param([Parameter(Mandatory)][string[]]$ComputerName, [ValidateSet('Restart', 'Shutdown')][string]$Mode = 'Restart',
          [int]$WarnMinutes = 5, [string]$Message, [int]$MaxWaitMinutes = 0, [string]$WorkDir, [string]$Source = '',
          [string]$Reason = 'p:2:17', [switch]$OnlyIfRequired, [pscredential]$Credential)
    Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:PowerStartBlock -Credential $Credential `
        -ArgumentList $Mode, $WarnMinutes, $Message, $MaxWaitMinutes, $WorkDir, $script:DUPowerGuardScript, $Source, $Reason, ([bool]$OnlyIfRequired)
}
