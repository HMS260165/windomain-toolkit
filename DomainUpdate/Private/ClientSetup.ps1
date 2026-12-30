<#
    WinDomain Toolkit (DomainUpdate) - Client-Einrichtung zuverlässig machen (ab v5.0.4)

    - Get-DUWinRMErrorHint      : WinRM-/Installationsfehler in eine verständliche Abhilfe übersetzen
    - Test-DUClientReadiness    : Vorprüfung je Rechner (Netz, WinRM, Rechte, Aufgabenplanung, SYSTEM-Task, winget,
                                  Freigaben, Uhrzeit, Speicher, Worker/Task). Ergebnis gecacht für die GUI.
    - Repair-DUClient           : Selbstheilung der gefundenen Punkte (Aufgabenplanung starten, Uhrzeit, hängende
                                  Läufe beenden, winget-Quellen zurücksetzen, Worker neu installieren)
    - New-DUWorkerShare         : Freigabe für das Client-Paket anlegen (Domänencomputer: Lesen)
    - Enable-DUWorkerGpo        : Worker automatisch per Gruppenrichtlinie verteilen und täglich selbst reparieren
                                  (geplanter Task als SYSTEM ruft Install-DUClient.ps1 von der Freigabe auf) - ohne WinRM
#>

# ---------------------------------------------------------------------------
# Fehlertexte
# ---------------------------------------------------------------------------
function Get-DUWinRMErrorHint {
    <# .SYNOPSIS  Übersetzt eine Fehlermeldung (WinRM, Installation) in eine konkrete Abhilfe. Leer, wenn nichts bekannt ist. #>
    param([string]$Message)
    if (-not $Message) { return '' }
    switch -Regex ($Message) {
        'DNS-Name nicht auflösbar|No such host|nicht aufgelöst'
            { return 'DNS-Eintrag fehlt: am Client "ipconfig /registerdns" ausführen bzw. DNS-Server/Domänenmitgliedschaft prüfen.' }
        'Port \d+ geschlossen|WinRM-Dienst aus'
            { return 'WinRM ist auf dem Client aus: GPO "WinRM für Update-Server" (Einrichtung > WinRM) oder einmalig Tools\Rechner-Einrichten.cmd am Rechner.' }
        'Zeitüberschreitung \(Firewall|TimedOut|timed out|Zeitüberschreitung'
            { return 'Rechner aus, im Energiesparmodus oder Firewall blockiert 5985: aufwecken (Computer > Aufwecken) oder Rechner-Einrichten.cmd am Rechner ausführen.' }
        'Rechner nicht erreichbar|Netz nicht erreichbar|HostUnreachable'
            { return 'Keine Netzverbindung zum Rechner (anderes Subnetz/VPN/WLAN "Öffentlich"?).' }
        'Access is denied|Zugriff verweigert|0x80070005|AccessDenied'
            { return 'Zugriff verweigert: angemeldetes Konto ist auf dem Client kein Administrator. Domänen-Admin verwenden oder Zugangsdaten je Rechner hinterlegen; bei lokalen Konten LocalAccountTokenFilterPolicy (Rechner-Einrichten.cmd, Frage "Lokale Admins remote").' }
        'Kerberos|0x80090322|0x8009030e|0x80090311|SPN|authentication mechanism|Authentifizierungsmechanismus'
            { return 'Kerberos-Anmeldung fehlgeschlagen: Rechner per DNS-Namen (nicht per IP) ansprechen, Uhrzeit und Computerkonto prüfen. Rechner außerhalb der Domäne: Einrichtung > Fremdrechner zulassen (TrustedHosts + Zugangsdaten).' }
        'TrustedHosts|vertrauenswürdige Hosts'
            { return 'Rechner ist nicht in der Domäne bzw. per IP angesprochen: Einrichtung > Fremdrechner zulassen (TrustedHosts + Zugangsdaten).' }
        '0x80338012|0x803380E4|cannot complete the operation|kann den Vorgang nicht abschließen|WinRM cannot|WinRM kann'
            { return 'WinRM antwortet nicht: Dienst WinRM am Client prüfen, Firewall-Regel für 5985 vom Update-Server, Netzwerkprofil nicht "Öffentlich" (Rechner-Einrichten.cmd mit Option D zeigt alles).' }
        'not digitally signed|nicht digital signiert|ExecutionPolicy|Ausführungsrichtlinie'
            { return 'Ausführungsrichtlinie per GPO verhindert Skripte: Sicherheit > Skripte signieren oder Richtlinie auf RemoteSigned/Bypass für Computer setzen.' }
        'ConstrainedLanguage|Sprachmodus|language mode'
            { return 'AppLocker/WDAC erzwingt den eingeschränkten Sprachmodus: Ausnahme für C:\ProgramData\DomainUpdate und den Update-Server anlegen.' }
        'MaxMemoryPerShellMB|quota|Kontingent|OutOfMemory'
            { return 'WinRM-Speicherkontingent zu klein: am Client "winrm set winrm/config/winrs @{MaxMemoryPerShellMB=`"2048`"}".' }
        'Speicherplatz|disk full|0x80070070'
            { return 'Speicherplatz auf dem Client freigeben (Hygiene > Temp leeren).' }
        'Aufgabenplanung|Task Scheduler|Schedule'
            { return 'Dienst Aufgabenplanung prüfen (Reparieren startet ihn), sonst Rechner neu starten.' }
        'Virenschutz|Controlled Folder|Überwachter Ordnerzugriff'
            { return 'Defender "Überwachter Ordnerzugriff" oder Virenschutz blockiert C:\ProgramData\DomainUpdate: Ausnahme für powershell.exe anlegen.' }
    }
    ''
}

function Test-DUTransientError([string]$Message) {
    # Vorübergehende Fehler (lohnt sich zu wiederholen) gegenüber dauerhaften (Rechte, Kerberos, Richtlinie)
    if (-not $Message) { return $false }
    if ($Message -match 'Access is denied|Zugriff verweigert|0x80070005|Kerberos|0x80090322|TrustedHosts|signiert|signed|ConstrainedLanguage|DNS-Name nicht') { return $false }
    $Message -match 'Zeitüberschreitung|timed out|TimedOut|nicht erreichbar|Keine Antwort|cannot complete|kann den Vorgang nicht|0x80338012|connection|Verbindung|aborted|abgebrochen|broken|busy|beschäftigt|Aufgabenplanung'
}

# ---------------------------------------------------------------------------
# Vorprüfung je Rechner
# ---------------------------------------------------------------------------
$script:DUClientProbeBlock = {
    param([string]$WorkDir, [string]$CacheShare, [string]$PackageShare, [long]$ServerUtcTicks, [int]$RunTimeoutMinutes)
    $o = [ordered]@{}
    $o.PSVersion = $PSVersionTable.PSVersion.ToString()
    $o.LanguageMode = [string]$ExecutionContext.SessionState.LanguageMode
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $o.OS = [string]$os.Caption; $o.Build = [string]$os.BuildNumber; $o.ProductType = [int]$os.ProductType
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $o.User = $id.Name
    $o.IsAdmin = ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $o.ExecPolicyGpo = try { [string](Get-ExecutionPolicy -Scope MachinePolicy) } catch { '' }
    $svc = Get-Service Schedule -ErrorAction SilentlyContinue
    $o.Schedule = if ($svc) { [string]$svc.Status } else { 'fehlt' }
    $drv = Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f $WorkDir.Substring(0, 2)) -ErrorAction SilentlyContinue
    $o.FreeMB = if ($drv) { [int]($drv.FreeSpace / 1MB) } else { -1 }
    $o.SkewSeconds = [int]([datetime]::UtcNow - [datetime]::new($ServerUtcTicks, 'Utc')).TotalSeconds
    $w = Join-Path $WorkDir 'Worker.ps1'
    $o.WorkerVersion = ''
    if (Test-Path $w) { if ((Get-Content $w -Raw -Encoding UTF8) -match 'DU-WORKER-VERSION:\s*([\d\.]+)') { $o.WorkerVersion = $Matches[1] } }
    $t = Get-ScheduledTask -TaskName 'DomainUpdate-Scheduled' -ErrorAction SilentlyContinue
    $o.TaskState = if ($t) { [string]$t.State } else { '' }
    $o.TaskLastResult = ''
    if ($t) { try { $o.TaskLastResult = '0x{0:X8}' -f [int](Get-ScheduledTaskInfo -TaskName 'DomainUpdate-Scheduled').LastTaskResult } catch { } }
    # Hängender Push-Lauf (Task blieb nach Abbruch stehen)
    $o.StaleRun = $false
    $rt = Get-ScheduledTask -TaskName 'DomainUpdate-Worker' -ErrorAction SilentlyContinue
    if ($rt -and $rt.State -eq 'Running') {
        $i = $rt | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
        if ($i -and $i.LastRunTime -and ((Get-Date) - $i.LastRunTime).TotalMinutes -gt ($RunTimeoutMinutes + 15)) { $o.StaleRun = $true }
    }
    $o.RebootPending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                       (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    $o.WuBusy = try { [bool](New-Object -ComObject Microsoft.Update.Installer).IsBusy } catch { $false }
    $o.LastLog = ''
    $lf = Join-Path $WorkDir 'worker.log'
    if (Test-Path $lf) { $o.LastLog = [string](@(Get-Content $lf -Tail 40 -ErrorAction SilentlyContinue | Where-Object { $_ -match '\[(ERROR|WARN)\]' }) | Select-Object -Last 1) }

    # SYSTEM-Probe: genau der Weg, den der Worker nimmt (geplanter Task als SYSTEM)
    $o.Probe = $null; $o.ProbeError = ''
    if ($o.IsAdmin -and $o.Schedule -eq 'Running') {
        $dir = Join-Path $env:ProgramData 'DomainUpdate-Setup'
        New-Item -ItemType Directory -Path $dir -Force -ErrorAction SilentlyContinue | Out-Null
        $ps1 = Join-Path $dir 'probe.ps1'; $out = Join-Path $dir 'probe.json'
        Remove-Item $out -Force -ErrorAction SilentlyContinue
        $probe = @'
param([string]$OutFile, [string]$Cache, [string]$Pkg)
$r = [ordered]@{ User = [Security.Principal.WindowsIdentity]::GetCurrent().Name; Winget = ''; WingetVersion = ''; WingetError = ''; Cache = $null; Package = $null; LanguageMode = [string]$ExecutionContext.SessionState.LanguageMode }
$cand = @(Get-ChildItem "$env:ProgramFiles\WindowsApps\Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe\winget.exe" -ErrorAction SilentlyContinue |
    Sort-Object { $v = $null; if ([version]::TryParse(($_.Directory.Name -split '_')[1], [ref]$v)) { $v } else { [version]'0.0' } } -Descending | ForEach-Object FullName)
foreach ($p in $cand) {
    # erst alles lesen, dann auswerten (wie Test-WingetExe im Worker), sonst stimmt der Rückgabewert nicht
    try { $v = @(& $p --version 2>&1 | ForEach-Object { "$_" }); $code = $LASTEXITCODE; $v = @($v | Where-Object { $_ -match '^\s*v?\d+\.\d+' })[0]; if ($code -eq 0 -and $v) { $r.Winget = $p; $r.WingetVersion = "$v".Trim(); break } else { $r.WingetError = ('{0} startet nicht (0x{1:X8})' -f $p, $code) } } catch { $r.WingetError = $_.Exception.Message }
}
if (-not $cand) { $r.WingetError = 'nicht vorhanden' }
if ($Cache) { $r.Cache = [bool](Test-Path -LiteralPath $Cache -ErrorAction SilentlyContinue) }
if ($Pkg)   { $r.Package = [bool](Test-Path -LiteralPath (Join-Path $Pkg 'Install-DUClient.ps1') -ErrorAction SilentlyContinue) }
$r | ConvertTo-Json | Set-Content -Path $OutFile -Encoding UTF8
'@
        try {
            [IO.File]::WriteAllText($ps1, $probe, (New-Object Text.UTF8Encoding($true)))
            $tn = 'DomainUpdate-Probe'
            $argLine = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$ps1`" -OutFile `"$out`" -Cache `"$CacheShare`" -Pkg `"$PackageShare`""
            $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $argLine
            $pri = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
            $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
            Register-ScheduledTask -TaskName $tn -Action $act -Principal $pri -Settings $set -Force -ErrorAction Stop | Out-Null
            Start-ScheduledTask -TaskName $tn -ErrorAction Stop
            $end = (Get-Date).AddSeconds(90)
            while (-not (Test-Path $out) -and (Get-Date) -lt $end) { Start-Sleep -Milliseconds 700 }
            Start-Sleep -Milliseconds 300
            if (Test-Path $out) { $o.Probe = Get-Content $out -Raw -Encoding UTF8 | ConvertFrom-Json }
            else {
                $code = try { '0x{0:X8}' -f [int](Get-ScheduledTaskInfo -TaskName $tn).LastTaskResult } catch { '?' }
                $o.ProbeError = "SYSTEM-Testaufgabe lieferte nach 90 s kein Ergebnis (Code $code). Virenschutz/AppLocker oder Ausführungsrichtlinie prüfen."
            }
        }
        catch { $o.ProbeError = "SYSTEM-Testaufgabe nicht möglich: $($_.Exception.Message)" }
        finally {
            Unregister-ScheduledTask -TaskName 'DomainUpdate-Probe' -Confirm:$false -ErrorAction SilentlyContinue
            Remove-Item $ps1, $out -Force -ErrorAction SilentlyContinue
        }
    }
    [pscustomobject]$o
}

$script:DUClientDocs = @{
    C01 = 'https://learn.microsoft.com/de-de/windows/win32/winrm/installation-and-configuration-for-windows-remote-management'
    C02 = 'https://learn.microsoft.com/de-de/powershell/scripting/security/remoting/winrmsecurity'
    C04 = 'https://learn.microsoft.com/de-de/powershell/module/microsoft.powershell.core/about/about_execution_policies'
    C08 = 'https://learn.microsoft.com/de-de/windows-server/networking/windows-time-service/windows-time-service-tools-and-settings'
    C12 = 'https://learn.microsoft.com/de-de/windows/package-manager/winget/'
}

function Get-DUClientCheckCachePath([hashtable]$Config) {
    $WhatIfPreference = $false
    $d = Join-Path (Get-DUVulnCacheDir $Config) 'ClientCheck'
    New-Item -ItemType Directory -Path $d -Force -WhatIf:$false | Out-Null
    Join-Path $d 'letzte-pruefung.json'
}

function Get-DUClientReadinessFindings {
    <# .SYNOPSIS  Bewertet die Rohdaten eines Rechners (testbar ohne Netz). Eine Zeile je Prüfpunkt. #>
    param([Parameter(Mandatory)][string]$ComputerName, $Reach, $Data, [string]$RemoteError, [string]$WorkerVersion, [hashtable]$Config, [datetime]$Now = (Get-Date))
    $rows = New-Object System.Collections.Generic.List[object]
    $add = { param($Id, $Ampel, $Bereich, $Pruefung, $Wert, $Hinweis, $Fix)
        $rows.Add([pscustomobject]@{ Computer = ($ComputerName -split '\.')[0].ToUpper(); Target = $ComputerName; Id = $Id; Ampel = $Ampel; Bereich = $Bereich
            Pruefung = $Pruefung; Wert = $Wert; Hinweis = $Hinweis; Fix = $Fix; FixText = $(switch ($Fix) { 'StartSchedule' { 'Aufgabenplanung starten' } 'TimeSync' { 'Uhrzeit synchronisieren' } 'ClearStale' { 'hängenden Lauf beenden' } 'WingetReset' { 'winget-Quellen zurücksetzen' } 'InstallWorker' { 'Worker (neu) installieren' } default { '' } })
            Doku = [string]$script:DUClientDocs[$Id]; Geprueft = $Now.ToString('s') }) }

    if ($Reach -and -not $Reach.Reachable) {
        $why = [string]$Reach.Reason
        if ($Reach.Ping -eq $true -and $why -match 'Zeitüberschreitung') { $why = 'Rechner antwortet auf Ping, aber Port 5985 ist blockiert (Firewall/WinRM)' }
        elseif ($Reach.Ping -eq $false -and $why -match 'Zeitüberschreitung') { $why = 'Rechner antwortet weder auf Ping noch auf 5985 (aus, Standby oder Firewall)' }
        $hint = if ($Reach.Ping -eq $true -and $why -match 'Ping') { 'Rechner läuft, aber WinRM ist blockiert: GPO "WinRM für Update-Server" (Einrichtung > WinRM), Netzwerkprofil nicht "Öffentlich", sonst Tools\Rechner-Einrichten.cmd am Rechner.' } else { Get-DUWinRMErrorHint ([string]$Reach.Reason) }
        & $add 'C01' 'Rot' 'Netz' 'Erreichbarkeit (DNS, WinRM 5985)' $why $hint ''
        return $rows
    }
    & $add 'C01' 'Grün' 'Netz' 'Erreichbarkeit (DNS, WinRM 5985)' "erreichbar$(if ($Reach.Address) { " ($($Reach.Address))" })" '' ''
    if ($RemoteError -or -not $Data) {
        $msg = if ($RemoteError) { $RemoteError } else { 'keine Antwort' }
        & $add 'C02' 'Rot' 'Anmeldung' 'WinRM-Anmeldung und Befehl' $msg (Get-DUWinRMErrorHint $msg) ''
        return $rows
    }
    $d = $Data
    if ($d.IsAdmin) { & $add 'C02' 'Grün' 'Anmeldung' 'WinRM-Anmeldung, Adminrechte' "ok ($($d.User))" '' '' }
    else { & $add 'C02' 'Rot' 'Anmeldung' 'WinRM-Anmeldung, Adminrechte' "angemeldet als $($d.User), aber ohne Adminrechte" (Get-DUWinRMErrorHint 'Access is denied') '' }

    $psOk = [version]$d.PSVersion -ge [version]'5.1'
    if (-not $psOk) { & $add 'C03' 'Rot' 'PowerShell' 'PowerShell-Version' $d.PSVersion 'Windows Management Framework 5.1 installieren.' '' }
    elseif ($d.LanguageMode -ne 'FullLanguage') { & $add 'C03' 'Rot' 'PowerShell' 'Sprachmodus' $d.LanguageMode (Get-DUWinRMErrorHint 'ConstrainedLanguage') '' }
    else { & $add 'C03' 'Grün' 'PowerShell' 'Version und Sprachmodus' "$($d.PSVersion), $($d.LanguageMode)" '' '' }

    if ($d.ExecPolicyGpo -in 'AllSigned', 'Restricted') { & $add 'C04' 'Rot' 'PowerShell' 'Ausführungsrichtlinie per GPO' $d.ExecPolicyGpo 'Per GPO erzwungen, -ExecutionPolicy Bypass greift nicht: Skripte signieren (Sicherheit > Skripte signieren) oder GPO auf RemoteSigned setzen.' '' }
    elseif ($d.ExecPolicyGpo -eq 'RemoteSigned') { & $add 'C04' 'Gelb' 'PowerShell' 'Ausführungsrichtlinie per GPO' $d.ExecPolicyGpo 'Lokale Skripte laufen; Skripte von der Freigabe (GPO-Verteilung) brauchen eine Signatur.' '' }
    else { & $add 'C04' 'Grün' 'PowerShell' 'Ausführungsrichtlinie per GPO' $(if ($d.ExecPolicyGpo -and $d.ExecPolicyGpo -ne 'Undefined') { $d.ExecPolicyGpo } else { 'nicht per GPO gesetzt' }) '' '' }

    if ($d.Schedule -ne 'Running') { & $add 'C05' 'Rot' 'System' 'Dienst Aufgabenplanung' $d.Schedule 'Ohne Aufgabenplanung läuft kein Worker.' 'StartSchedule' }
    else { & $add 'C05' 'Grün' 'System' 'Dienst Aufgabenplanung' 'läuft' '' '' }

    if ($d.ProbeError) { & $add 'C06' 'Rot' 'System' 'Testaufgabe als SYSTEM' $d.ProbeError (Get-DUWinRMErrorHint $d.ProbeError) '' }
    elseif ($d.Probe) {
        if ($d.Probe.LanguageMode -and $d.Probe.LanguageMode -ne 'FullLanguage') { & $add 'C06' 'Rot' 'System' 'Testaufgabe als SYSTEM' "läuft, aber Sprachmodus $($d.Probe.LanguageMode)" (Get-DUWinRMErrorHint 'ConstrainedLanguage') '' }
        else { & $add 'C06' 'Grün' 'System' 'Testaufgabe als SYSTEM' "ok ($($d.Probe.User))" '' '' }
    }

    $min = 1024
    if ($d.FreeMB -ge 0 -and $d.FreeMB -lt 300) { & $add 'C07' 'Rot' 'System' 'Freier Speicher Systemlaufwerk' "$($d.FreeMB) MB" 'Für Updates mindestens einige GB freigeben (Hygiene > Temp leeren).' '' }
    elseif ($d.FreeMB -ge 0 -and $d.FreeMB -lt $min * 5) { & $add 'C07' 'Gelb' 'System' 'Freier Speicher Systemlaufwerk' "$($d.FreeMB) MB" 'Knapp für kumulative Updates (empfohlen > 5 GB).' '' }
    elseif ($d.FreeMB -ge 0) { & $add 'C07' 'Grün' 'System' 'Freier Speicher Systemlaufwerk' ('{0:N1} GB' -f ($d.FreeMB / 1024)) '' '' }

    $skew = [math]::Abs([int]$d.SkewSeconds)
    if ($skew -gt 240) { & $add 'C08' 'Rot' 'System' 'Uhrzeit-Abweichung zum Server' "$skew s" 'Ab 5 Minuten scheitert Kerberos (WinRM, Freigaben).' 'TimeSync' }
    elseif ($skew -gt 60) { & $add 'C08' 'Gelb' 'System' 'Uhrzeit-Abweichung zum Server' "$skew s" 'Zeitsynchronisation prüfen (w32tm /query /status).' 'TimeSync' }
    else { & $add 'C08' 'Grün' 'System' 'Uhrzeit-Abweichung zum Server' "$skew s" '' '' }

    $wantTask = [bool]($Config.Deployment.Schedule -and $Config.Deployment.Schedule.Enabled)
    if (-not $d.WorkerVersion) { & $add 'C09' $(if ($wantTask) { 'Gelb' } else { 'Info' }) 'Worker' 'Worker (geplante Läufe)' 'nicht installiert' $(if ($wantTask) { 'Für geplante Läufe den Worker verteilen. Push-Läufe aus der GUI brauchen ihn nicht.' } else { 'Nur für geplante Läufe nötig; Push-Läufe aus der GUI bringen den Worker selbst mit.' }) 'InstallWorker' }
    elseif ($WorkerVersion -and $d.WorkerVersion -ne $WorkerVersion) { & $add 'C09' 'Gelb' 'Worker' 'Worker (geplante Läufe)' "v$($d.WorkerVersion), aktuell v$WorkerVersion" 'Worker aktualisieren.' 'InstallWorker' }
    else { & $add 'C09' 'Grün' 'Worker' 'Worker (geplante Läufe)' "v$($d.WorkerVersion)" '' '' }
    if ($d.WorkerVersion -and $wantTask) {
        if (-not $d.TaskState) { & $add 'C10' 'Gelb' 'Worker' 'Geplanter Task DomainUpdate-Scheduled' 'fehlt' 'Worker neu installieren legt den Task wieder an.' 'InstallWorker' }
        elseif ($d.TaskState -eq 'Disabled') { & $add 'C10' 'Gelb' 'Worker' 'Geplanter Task DomainUpdate-Scheduled' 'deaktiviert' 'Worker neu installieren aktiviert ihn wieder.' 'InstallWorker' }
        else { & $add 'C10' 'Grün' 'Worker' 'Geplanter Task DomainUpdate-Scheduled' "$($d.TaskState), letztes Ergebnis $($d.TaskLastResult)" '' '' }
    }
    if ($d.StaleRun) { & $add 'C11' 'Rot' 'Worker' 'Hängender Update-Lauf' 'Aufgabe DomainUpdate-Worker läuft seit über dem Zeitlimit' 'Blockiert neue Läufe ("beschäftigt").' 'ClearStale' }
    if ($d.LastLog) { & $add 'C17' 'Info' 'Worker' 'Letzte Warnung im worker.log' $d.LastLog '' '' }

    $isServerOld = $d.ProductType -ne 1 -and [int]$d.Build -lt 26100
    if ($d.Probe) {
        if ($d.Probe.Winget) { & $add 'C12' 'Grün' 'Software' 'winget im SYSTEM-Kontext' $d.Probe.WingetVersion '' '' }
        elseif ($isServerOld) { & $add 'C12' 'Info' 'Software' 'winget im SYSTEM-Kontext' 'nicht verfügbar (ältere Server-Version)' 'Third-Party-Updates hier nur über Chocolatey oder manuell.' '' }
        elseif ($d.Probe.WingetError -eq 'nicht vorhanden') { & $add 'C12' 'Gelb' 'Software' 'winget im SYSTEM-Kontext' 'App-Installer nicht bereitgestellt' 'Microsoft Store > App-Installer aktualisieren oder als Admin: Repair-WinGetPackageManager -AllUsers (Modul Microsoft.WinGet.Client).' '' }
        else { & $add 'C12' 'Rot' 'Software' 'winget im SYSTEM-Kontext' $d.Probe.WingetError 'App-Installer aktualisieren (Store) bzw. Repair-WinGetPackageManager -AllUsers; danach winget-Quellen zurücksetzen.' 'WingetReset' }
        if ($null -ne $d.Probe.Cache) {
            if ($d.Probe.Cache) { & $add 'C13' 'Grün' 'Freigaben' 'Server-Cache als SYSTEM lesbar' $Config.Cache.Share '' '' }
            else { & $add 'C13' 'Gelb' 'Freigaben' 'Server-Cache als SYSTEM lesbar' "kein Zugriff auf $($Config.Cache.Share)" 'Computerkonten (Domänencomputer) brauchen Leserecht auf Freigabe und Ordner, sonst lädt jeder Client selbst aus dem Internet.' '' }
        }
        if ($null -ne $d.Probe.Package) {
            if ($d.Probe.Package) { & $add 'C14' 'Grün' 'Freigaben' 'Client-Paket als SYSTEM lesbar' $Config.Deployment.PackageShare '' '' }
            else { & $add 'C14' 'Gelb' 'Freigaben' 'Client-Paket als SYSTEM lesbar' "kein Zugriff auf $($Config.Deployment.PackageShare)" 'Domänencomputer brauchen Leserecht; Paket ggf. neu veröffentlichen (Einrichtung > Worker > automatisch per GPO).' '' }
        }
    }
    if ($d.RebootPending) { & $add 'C15' 'Gelb' 'System' 'Neustart ausstehend' 'ja' 'Manche Updates lassen sich erst nach dem Neustart installieren.' '' }
    if ($d.WuBusy) { & $add 'C16' 'Info' 'System' 'Windows Update installiert gerade' 'ja' 'Das Tool wartet bei der Installation automatisch.' '' }
    $rows
}

function Test-DUClientReadiness {
    <#
    .SYNOPSIS
        Vorprüfung je Rechner: Netz/DNS, WinRM, Adminrechte, PowerShell, Ausführungsrichtlinie, Aufgabenplanung,
        Testaufgabe als SYSTEM (genau der Weg des Workers), winget als SYSTEM, Freigaben, Uhrzeit, Speicher, Worker/Task.
        Ergebnis wird gespeichert (Cache\ClientCheck) und mit -Cached erneut angezeigt.
    .EXAMPLE  Test-DUClientReadiness -ComputerName PC01,PC02 | Where-Object Ampel -ne 'Grün'
    #>
    [CmdletBinding()]
    param([string[]]$ComputerName, [string]$SearchBase, [switch]$Cached, [string]$ConfigPath, [pscredential]$Credential)
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $cp = Get-DUClientCheckCachePath $cfg
    if ($Cached) {
        if (-not (Test-Path $cp)) { throw 'Noch keine Clientprüfung vorhanden: Test-DUClientReadiness ohne -Cached ausführen.' }
        $all = @(Read-DUJsonArray -Path $cp)
        if ($ComputerName) { $short = @($ComputerName | ForEach-Object { ($_ -split '\.')[0].ToUpper() }); $all = @($all | Where-Object { $_.Computer -in $short }) }
        return $all
    }
    $targets = @(Resolve-DUTargets -Config $cfg -ComputerName $ComputerName -SearchBase $SearchBase)
    if (-not $targets) { Write-DULog 'Keine Zielrechner.' 'WARN'; return }
    Write-DULog "Clientprüfung: $($targets.Count) Rechner ..."
    $port = $cfg.Execution.WinRMPort
    $local = @($targets | Where-Object { Test-DUIsLocal $_ })
    $remote = @($targets | Where-Object { -not (Test-DUIsLocal $_) })
    $reach = @{}
    if ($remote) {
        foreach ($r in @(Test-DUReachability -ComputerName $remote -Port $port)) { $reach[$r.ComputerName] = $r | Select-Object *, @{ n = 'Ping'; e = { $null } } }
        $down = @($reach.Values | Where-Object { -not $_.Reachable -and $_.Address })
        if ($down) { foreach ($p in @(Test-DUPing -IP @($down.Address))) { foreach ($x in $down) { if ($x.Address -eq $p.IP) { $x.Ping = $p.Online } } } }
    }
    foreach ($l in $local) { $reach[$l] = [pscustomobject]@{ ComputerName = $l; Reachable = $true; Address = 'lokal'; Reason = ''; Ping = $true } }
    $online = @($targets | Where-Object { $reach[$_].Reachable })
    $cache = if ($cfg.Cache.Enabled -and $cfg.Cache.Share) { [string]$cfg.Cache.Share } else { '' }
    $pkg = [string]$cfg.Deployment.PackageShare
    $data = @{}; $errs = @{}
    if ($online) {
        $p = @{ ComputerName = $online; ScriptBlock = $script:DUClientProbeBlock; Credential = $Credential; ThrottleLimit = $cfg.Execution.ThrottleLimit; Port = $port
                ArgumentList = $cfg.Execution.WorkDir, $cache, $pkg, [datetime]::UtcNow.Ticks, [int]$cfg.Execution.TimeoutMinutes }
        foreach ($r in @(Invoke-DUOnTargets @p)) {
            $k = @($online | Where-Object { ($_ -split '\.')[0] -eq ($r.ComputerName -split '\.')[0] })[0]
            if (-not $k) { $k = $r.ComputerName }
            if ($r.Ok) { $data[$k] = $r.Data } else { $errs[$k] = $r.Error }
        }
    }
    $wv = Get-DUWorkerVersion
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($t in $targets) {
        foreach ($x in @(Get-DUClientReadinessFindings -ComputerName $t -Reach $reach[$t] -Data $data[$t] -RemoteError $errs[$t] -WorkerVersion $wv -Config $cfg)) { $rows.Add($x) }
        $bad = @($rows | Where-Object { $_.Target -eq $t -and $_.Ampel -eq 'Rot' })
        Write-DULog ("{0} : Clientprüfung {1}" -f $t, $(if ($bad) { "PROBLEM: $(@($bad | ForEach-Object { "$($_.Pruefung): $($_.Wert)" }) -join ' | ')" } else { 'ok' })) $(if ($bad) { 'WARN' } else { 'OK' })
    }
    # mit älteren Ergebnissen anderer Rechner zusammenführen
    $keep = @()
    if (Test-Path $cp) { $short = @($targets | ForEach-Object { ($_ -split '\.')[0].ToUpper() }); $keep = @(Read-DUJsonArray -Path $cp | Where-Object { $_.Computer -notin $short }) }
    $allRows = @($keep) + @($rows.ToArray())
    try { ConvertTo-Json -InputObject @($allRows) -Depth 4 | Set-Content -Path $cp -Encoding UTF8 } catch { Write-DULog "Clientprüfung nicht gespeichert: $($_.Exception.Message)" 'WARN' }
    $rows.ToArray()
}

# ---------------------------------------------------------------------------
# Selbstheilung
# ---------------------------------------------------------------------------
$script:DUClientFixBlock = {
    param([string[]]$Fix, [string]$WorkDir)
    $done = New-Object System.Collections.Generic.List[string]
    $errs = New-Object System.Collections.Generic.List[string]
    foreach ($f in $Fix) {
        try {
            switch ($f) {
                'StartSchedule' { Set-Service Schedule -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service Schedule -ErrorAction Stop; $done.Add('Aufgabenplanung gestartet') }
                'TimeSync'      { & w32tm.exe /config /syncfromflags:domhier /update | Out-Null; Restart-Service W32Time -ErrorAction SilentlyContinue; & w32tm.exe /resync /force | Out-Null; $done.Add("Uhrzeit synchronisiert (w32tm $LASTEXITCODE)") }
                'ClearStale'    {
                    Stop-ScheduledTask -TaskName 'DomainUpdate-Worker' -ErrorAction SilentlyContinue
                    Unregister-ScheduledTask -TaskName 'DomainUpdate-Worker' -Confirm:$false -ErrorAction SilentlyContinue
                    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
                        Where-Object { $_.CommandLine -like "*$WorkDir\Worker.ps1*" -and $_.CommandLine -notlike '*-Scheduled*' } |
                        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
                    $done.Add('hängenden Lauf beendet')
                }
                'WingetReset'   {
                    $w = Get-ChildItem "$env:ProgramFiles\WindowsApps\Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe\winget.exe" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
                    if (-not $w) { throw 'winget nicht vorhanden (App-Installer bereitstellen)' }
                    # als SYSTEM ausführen, denn die SYSTEM-Quellen sind die, die der Worker nutzt
                    $cmd = "& '$($w.FullName)' source reset --force --disable-interactivity; & '$($w.FullName)' source update --disable-interactivity"
                    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
                    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $enc"
                    $pri = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
                    Register-ScheduledTask -TaskName 'DomainUpdate-WingetReset' -Action $act -Principal $pri -Force | Out-Null
                    Start-ScheduledTask -TaskName 'DomainUpdate-WingetReset'
                    $end = (Get-Date).AddMinutes(3)
                    do { Start-Sleep -Seconds 3; $st = (Get-ScheduledTask -TaskName 'DomainUpdate-WingetReset').State } while ($st -eq 'Running' -and (Get-Date) -lt $end)
                    Unregister-ScheduledTask -TaskName 'DomainUpdate-WingetReset' -Confirm:$false -ErrorAction SilentlyContinue
                    $done.Add('winget-Quellen als SYSTEM zurückgesetzt')
                }
            }
        }
        catch { $errs.Add("$f : $($_.Exception.Message)") }
    }
    [pscustomobject]@{ Steps = @($done); Errors = @($errs) }
}

function Repair-DUClient {
    <#
    .SYNOPSIS
        Behebt die Punkte der Clientprüfung: Aufgabenplanung starten, Uhrzeit synchronisieren, hängenden Lauf beenden,
        winget-Quellen (SYSTEM) zurücksetzen, Worker neu installieren. Ohne -Fix: alles, was die letzte Prüfung je Rechner vorschlägt.
    .EXAMPLE  Repair-DUClient -ComputerName PC01
    .EXAMPLE  Repair-DUClient -ComputerName PC01,PC02 -Fix InstallWorker
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string[]]$ComputerName, [ValidateSet('StartSchedule', 'TimeSync', 'ClearStale', 'WingetReset', 'InstallWorker')][string[]]$Fix,
          [string]$ConfigPath, [pscredential]$Credential, [switch]$NoRecheck)
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $plan = @{}
    if ($Fix) { foreach ($c in $ComputerName) { $plan[$c] = @($Fix) } }
    else {
        $cached = @(try { Test-DUClientReadiness -Cached -ComputerName $ComputerName -ConfigPath $cfg._ConfigPath } catch { })
        foreach ($c in $ComputerName) {
            $s = ($c -split '\.')[0].ToUpper()
            $plan[$c] = @($cached | Where-Object { $_.Computer -eq $s -and $_.Fix -and $_.Ampel -in 'Rot', 'Gelb' } | ForEach-Object Fix | Sort-Object -Unique)
        }
    }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($c in $ComputerName) {
        $f = @($plan[$c] | Where-Object { $_ -ne 'InstallWorker' })
        $wantWorker = @($plan[$c]) -contains 'InstallWorker'
        if (-not $f -and -not $wantWorker) { $out.Add([pscustomobject]@{ ComputerName = $c; Ok = $true; Steps = @('nichts zu reparieren'); Errors = @() }); continue }
        if (-not $PSCmdlet.ShouldProcess($c, "Reparieren: $((@($plan[$c])) -join ', ')")) { continue }
        $steps = @(); $errors = @()
        if ($f) {
            $r = @(Invoke-DUOnTargets -ComputerName $c -ScriptBlock $script:DUClientFixBlock -ArgumentList @($f), $cfg.Execution.WorkDir -Credential $Credential)[0]
            if ($r.Ok) { $steps += @($r.Data.Steps); $errors += @($r.Data.Errors) } else { $errors += "$($r.Error) $(Get-DUWinRMErrorHint $r.Error)".Trim() }
        }
        if ($wantWorker) {
            $w = @(Install-DUWorker -ComputerName $c -ConfigPath $cfg._ConfigPath -Force -Credential $Credential)[0]
            if ($w.Action -eq 'Failed') { $errors += "Worker: $($w.Error) $($w.Hint)".Trim() } else { $steps += "Worker $($w.Action) v$($w.Version)" }
        }
        foreach ($s in $steps) { Write-DULog "$c : Reparatur | $s" 'OK' }
        foreach ($e in $errors) { Write-DULog "$c : Reparatur FEHLER | $e" 'ERROR' }
        $out.Add([pscustomobject]@{ ComputerName = $c; Ok = (-not $errors); Steps = $steps; Errors = $errors })
    }
    if (-not $NoRecheck -and $out.Count) { try { Test-DUClientReadiness -ComputerName @($out | ForEach-Object ComputerName) -ConfigPath $cfg._ConfigPath -Credential $Credential | Out-Null } catch { } }
    $out.ToArray()
}

# ---------------------------------------------------------------------------
# Automatische Verteilung per Gruppenrichtlinie (ohne WinRM, selbstheilend)
# ---------------------------------------------------------------------------
function New-DUWorkerShare {
    <#
    .SYNOPSIS  Legt die Freigabe für das Client-Paket an (Standard C:\DomainUpdate-Client, Freigabe DomainUpdate-Client$),
               Domänencomputer und Domänen-Admins lesen, Administratoren Vollzugriff. Bestehende Freigabe bleibt unverändert.
    .EXAMPLE   New-DUWorkerShare
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Path = 'C:\DomainUpdate-Client', [string]$ShareName = 'DomainUpdate-Client$')
    $ex = Get-SmbShare -Name $ShareName -ErrorAction SilentlyContinue
    $unc = "\\$([System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName)\$ShareName"
    if ($ex) { Write-DULog "Freigabe $ShareName besteht bereits ($($ex.Path))."; return $unc }
    if (-not $PSCmdlet.ShouldProcess($Path, "Freigabe $ShareName anlegen")) { return }
    Write-DULanguageInfo
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    $sidDc = (New-Object Security.Principal.SecurityIdentifier((Get-ADDomain).DomainSID.Value + '-515')).Translate([Security.Principal.NTAccount]).Value   # Domänencomputer
    $sidAdm = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value
    $sidAu  = (New-Object Security.Principal.SecurityIdentifier('S-1-5-11')).Translate([Security.Principal.NTAccount]).Value     # Authentifizierte Benutzer (sprachunabhängig)
    New-SmbShare -Name $ShareName -Path $Path -ReadAccess $sidDc, $sidAu -FullAccess $sidAdm -Description 'WinDomain Toolkit: Client-Paket (Worker)' | Out-Null
    & icacls.exe $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "*$((Get-ADDomain).DomainSID.Value)-515:(OI)(CI)RX" '*S-1-5-11:(OI)(CI)RX' | Out-Null
    Write-DULog "Freigabe angelegt: $unc ($Path, Domänencomputer lesen)" 'OK'
    $unc
}

function Set-DUGpoTaskExtension {
    # Client-Side-Extension "Geplante Aufgaben" eintragen und GPO-Version erhöhen (AD + GPT.INI müssen übereinstimmen)
    param([Parameter(Mandatory)][guid]$GpoId)
    $dom = Get-ADDomain
    $gpoDir = "\\$($dom.DNSRoot)\SYSVOL\$($dom.DNSRoot)\Policies\{$GpoId}"
    $dn = "CN={$GpoId},CN=Policies,CN=System,$($dom.DistinguishedName)"
    $ad = Get-ADObject -Identity $dn -Properties gPCMachineExtensionNames, versionNumber
    $map = @{}
    foreach ($m in [regex]::Matches([string]$ad.gPCMachineExtensionNames, '\[([^\]]+)\]')) {
        $g = @([regex]::Matches($m.Groups[1].Value, '\{[0-9A-Fa-f\-]+\}') | ForEach-Object { $_.Value.ToUpper() })
        if ($g.Count) { $map[$g[0]] = @($g | Select-Object -Skip 1) }
    }
    $tool = '{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}'
    foreach ($cse in '{00000000-0000-0000-0000-000000000000}', '{AADCED64-746C-4633-A97C-D61349046527}') {
        if (-not $map.ContainsKey($cse)) { $map[$cse] = @() }
        if ($map[$cse] -notcontains $tool) { $map[$cse] = @($map[$cse]) + $tool }
    }
    $ext = ($map.Keys | Sort-Object | ForEach-Object { '[' + $_ + ((@($map[$_]) | Sort-Object) -join '') + ']' }) -join ''
    $ver = [int]$ad.versionNumber
    $newVer = (($ver -shr 16) -shl 16) + (($ver -band 0xFFFF) + 1)
    Set-ADObject -Identity $dn -Replace @{ gPCMachineExtensionNames = $ext; versionNumber = $newVer }
    $ini = Join-Path $gpoDir 'GPT.INI'
    $iniText = if (Test-Path $ini) { Get-Content $ini -Raw } else { "[General]`r`n" }
    if ($iniText -match 'Version=\d+') { $iniText = $iniText -replace 'Version=\d+', "Version=$newVer" } else { $iniText = $iniText.TrimEnd() + "`r`nVersion=$newVer`r`n" }
    [IO.File]::WriteAllText($ini, $iniText, [Text.Encoding]::ASCII)
}

function New-DUWorkerGpoTaskXml {
    # GPP-Aufgaben: einmalig sofort + dauerhaft (Systemstart + täglich, zufällig verzögert) -> Worker wird installiert und täglich geprüft/repariert
    param([Parameter(Mandatory)][string]$ScriptPath, [string]$DailyTime = '12:00')
    $now = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $arg = [System.Security.SecurityElement]::Escape("-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$ScriptPath`"")
    $u1 = '{' + ([guid]::NewGuid().ToString().ToUpper()) + '}'; $u2 = '{' + ([guid]::NewGuid().ToString().ToUpper()) + '}'; $fid = '{' + ([guid]::NewGuid().ToString().ToUpper()) + '}'
    $settings = @'
        <Settings>
          <IdleSettings><Duration>PT5M</Duration><WaitTimeout>PT1H</WaitTimeout><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
          <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
          <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
          <AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>true</StartWhenAvailable><RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable>
          <AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden><ExecutionTimeLimit>PT30M</ExecutionTimeLimit><Priority>7</Priority>
          <RestartOnFailure><Interval>PT15M</Interval><Count>3</Count></RestartOnFailure>
        </Settings>
'@
    $pri = '<Principals><Principal id="Author"><UserId>NT AUTHORITY\System</UserId><LogonType>S4U</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>'
    $act = "<Actions Context=`"Author`"><Exec><Command>powershell.exe</Command><Arguments>$arg</Arguments></Exec></Actions>"
    @"
<?xml version="1.0" encoding="utf-8"?>
<ScheduledTasks clsid="{CC63F200-7309-4ba0-B154-A71CD118DBCC}">
  <ImmediateTaskV2 clsid="{9756B581-76EC-4169-9AFC-0CA8D43ADB5F}" name="DomainUpdate Worker installieren" image="0" changed="$now" uid="$u1">
    <Properties action="C" name="DomainUpdate Worker installieren" runAs="NT AUTHORITY\System" logonType="S4U">
      <Task version="1.3">
        <RegistrationInfo><Author>DomainUpdate</Author><Description>Installiert den DomainUpdate-Worker von der Freigabe (einmalig sofort)</Description></RegistrationInfo>
        $pri
$($settings -replace '<RestartOnFailure>.*</RestartOnFailure>', '' -replace '</Settings>', '  <DeleteExpiredTaskAfter>PT0S</DeleteExpiredTaskAfter></Settings>')
        <Triggers><TimeTrigger><StartBoundary>%LocalTimeXmlEx%</StartBoundary><EndBoundary>%LocalTimeXmlEx%</EndBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>
        $act
      </Task>
    </Properties>
    <Filters><FilterRunOnce hidden="1" not="0" bool="AND" id="$fid"/></Filters>
  </ImmediateTaskV2>
  <TaskV2 clsid="{D8896631-B747-47a7-84A6-C155337F3BC8}" name="DomainUpdate Worker pruefen" image="2" changed="$now" uid="$u2">
    <Properties action="U" name="DomainUpdate Worker pruefen" runAs="NT AUTHORITY\System" logonType="S4U">
      <Task version="1.3">
        <RegistrationInfo><Author>DomainUpdate</Author><Description>Prueft taeglich und nach dem Start den DomainUpdate-Worker und repariert/aktualisiert ihn von der Freigabe</Description></RegistrationInfo>
        $pri
$settings
        <Triggers>
          <BootTrigger><Enabled>true</Enabled><Delay>PT5M</Delay></BootTrigger>
          <CalendarTrigger><StartBoundary>2026-01-01T$($DailyTime):00</StartBoundary><Enabled>true</Enabled><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay><RandomDelay>PT1H</RandomDelay></CalendarTrigger>
        </Triggers>
        $act
      </Task>
    </Properties>
  </TaskV2>
</ScheduledTasks>
"@
}

function Enable-DUWorkerGpo {
    <#
    .SYNOPSIS
        Verteilt den Worker automatisch per Gruppenrichtlinie - ohne WinRM und ohne Handarbeit:
        1. Client-Paket auf die Freigabe legen (Deployment.PackageShare, sonst wird DomainUpdate-Client$ angelegt)
        2. GPO "DomainUpdate - Worker verteilen" mit zwei Aufgaben (SYSTEM): einmalig sofort + bei jedem Start und täglich.
           Install-DUClient.ps1 ist idempotent: aktuell = nichts tun, veraltet/beschädigt/Task fehlt = reparieren.
        3. GPO mit der OU verknüpfen. Clients übernehmen das beim nächsten Gruppenrichtlinien-Update (ohne Neustart).
        Nach einem Toolkit-Update reicht Publish-DUWorkerPackage (oder erneut diese Funktion): die Clients holen sich die neue Version selbst.
    .EXAMPLE  Enable-DUWorkerGpo -TargetOU 'OU=Computer,DC=contoso,DC=local'
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$TargetOU, [string]$Path, [string]$GpoName = 'DomainUpdate - Worker verteilen', [string]$ConfigPath, [string]$DailyTime = '12:00')
    if (-not (Get-Module -ListAvailable GroupPolicy)) { throw 'Modul GroupPolicy fehlt. Server: Install-WindowsFeature GPMC | Windows 11: Add-WindowsCapability -Online -Name Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0' }
    Import-Module GroupPolicy, ActiveDirectory -Verbose:$false
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    if (-not $Path) { $Path = [string]$cfg.Deployment.PackageShare }
    if (-not $PSCmdlet.ShouldProcess("GPO '$GpoName' -> $TargetOU", 'Worker automatisch verteilen')) { return }
    if (-not $Path) {
        $Path = New-DUWorkerShare
        try { Set-DUConfigValue -Section Deployment -Key PackageShare -Value $Path -Comment 'Client-Paket (Worker), angelegt von Enable-DUWorkerGpo' -Config $cfg -Confirm:$false | Out-Null; Write-DULog "Konfiguration: Deployment.PackageShare = $Path" 'OK' }
        catch { Write-DULog "Deployment.PackageShare bitte in der Konfiguration eintragen: $Path ($($_.Exception.Message))" 'WARN' }
    }
    if ($Path -notmatch '^\\\\') { throw "Bitte eine UNC-Freigabe angeben (\\SERVER\Freigabe), kein lokaler Pfad: $Path" }
    Publish-DUWorkerPackage -Path $Path -ConfigPath $cfg._ConfigPath | Out-Null
    $script = Join-Path $Path 'Install-DUClient.ps1'

    $gpo = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue
    if (-not $gpo) { $gpo = New-GPO -Name $GpoName -Comment 'WinDomain Toolkit: installiert und repariert den DomainUpdate-Worker auf den Clients (geplante Aufgabe als SYSTEM, Paket von der Freigabe).'; Write-DULog "GPO angelegt: $GpoName" 'OK' }
    else { Write-DULog "GPO vorhanden, wird aktualisiert: $GpoName" }
    $dom = Get-ADDomain
    $stDir = "\\$($dom.DNSRoot)\SYSVOL\$($dom.DNSRoot)\Policies\{$($gpo.Id)}\Machine\Preferences\ScheduledTasks"
    New-Item -ItemType Directory -Path $stDir -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $stDir 'ScheduledTasks.xml'), (New-DUWorkerGpoTaskXml -ScriptPath $script -DailyTime $DailyTime), (New-Object System.Text.UTF8Encoding($false)))
    Set-DUGpoTaskExtension -GpoId $gpo.Id
    $linked = (Get-GPInheritance -Target $TargetOU).GpoLinks | Where-Object DisplayName -eq $GpoName
    if (-not $linked) { New-GPLink -Name $GpoName -Target $TargetOU -LinkEnabled Yes | Out-Null; Write-DULog "GPO verknüpft mit $TargetOU" 'OK' }
    Write-DULog "Worker-Verteilung per GPO aktiv: Clients installieren beim nächsten Gruppenrichtlinien-Update (spätestens ~2 h, sofort mit gpupdate /force) und prüfen danach bei jedem Start und täglich. Protokoll am Client: C:\ProgramData\DomainUpdate-Setup\install.log" 'OK'
    [pscustomobject]@{ GpoName = $GpoName; TargetOU = $TargetOU; PackageShare = $Path; GpoId = $gpo.Id }
}
