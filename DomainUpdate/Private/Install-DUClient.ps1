<#
    DomainUpdate - Client-Installer für den Worker

    Installiert/aktualisiert den Worker dauerhaft unter C:\ProgramData\DomainUpdate und
    registriert den geplanten Task "DomainUpdate-Scheduled" (SYSTEM).

    Wird verwendet:
      - vom Server per WinRM (Install-DUWorker / Uninstall-DUWorker)
      - per GPO als Computer-Startskript oder geplanter Task direkt von der Freigabe
        (Publish-DUWorkerPackage legt dieses Skript mit Worker.ps1 und job-scheduled.json ab)

    Aufruf von der Freigabe:  powershell.exe -ExecutionPolicy Bypass -File \\SRV\DomainUpdate$\Client\Install-DUClient.ps1
    Entfernen:                ... Install-DUClient.ps1 -Remove
#>
param(
    [string]$SourceDir,
    [string]$WorkDir = 'C:\ProgramData\DomainUpdate',
    [switch]$Remove,
    [switch]$Force,
    [switch]$LibraryOnly
)

function Get-DUVersionFromText([string]$Text) {
    if ($Text -match 'DU-WORKER-VERSION:\s*([\d\.]+)') { $Matches[1] } else { '0.0.0' }
}

function Write-DUFileSafe([string]$Path, [string]$Text, [System.Text.Encoding]$Encoding) {
    # erst in eine Temp-Datei schreiben, dann ersetzen: nie eine halb geschriebene Worker.ps1 hinterlassen
    $tmp = "$Path.tmp"
    [IO.File]::WriteAllText($tmp, $Text, $Encoding)
    Move-Item -LiteralPath $tmp -Destination $Path -Force
}

function Install-DUClientCore {
    param(
        [string]$WorkerText,
        [string]$JobJson,
        [string]$WorkDir = 'C:\ProgramData\DomainUpdate',
        [switch]$Remove,
        [switch]$Force
    )
    $taskName = 'DomainUpdate-Scheduled'
    $steps = New-Object System.Collections.Generic.List[string]
    $out = [ordered]@{ ComputerName = $env:COMPUTERNAME; Action = ''; Version = ''; PreviousVersion = ''; Schedule = ''; Error = $null; Hint = ''; Steps = @() }
    $stage = 'Start'
    try {
        if ($Remove) {
            foreach ($t in $taskName, 'DomainUpdate-Worker') {
                if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $t -Confirm:$false }
            }
            if (Test-Path $WorkDir) { Remove-Item $WorkDir -Recurse -Force -ErrorAction SilentlyContinue }
            $out.Action = 'Removed'
            return [pscustomobject]$out
        }

        # --- Vorprüfung und Selbstheilung ---------------------------------------
        $stage = 'Adminrechte'
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -and -not $id.IsSystem) {
            throw 'Keine Administratorrechte auf diesem Rechner.'
        }
        $stage = 'Aufgabenplanung'
        $svc = Get-Service -Name Schedule -ErrorAction SilentlyContinue
        if (-not $svc) { throw 'Dienst Aufgabenplanung (Schedule) fehlt.' }
        if ($svc.Status -ne 'Running') { Start-Service -Name Schedule -ErrorAction Stop; $steps.Add('Aufgabenplanung gestartet') }
        $stage = 'Speicherplatz'
        $drv = Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f ($WorkDir.Substring(0, 2))) -ErrorAction SilentlyContinue
        if ($drv -and $drv.FreeSpace -lt 200MB) { throw ("Zu wenig Speicherplatz auf {0}: {1:N0} MB frei." -f $drv.DeviceID, ($drv.FreeSpace / 1MB)) }

        $stage = 'Arbeitsordner'
        if (-not (Test-Path $WorkDir)) { New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null; $steps.Add("Ordner $WorkDir angelegt") }
        & icacls.exe $WorkDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
        if ($LASTEXITCODE -ne 0) { $steps.Add("Rechte auf $WorkDir nicht gesetzt (icacls $LASTEXITCODE)") }

        $workerPath = Join-Path $WorkDir 'Worker.ps1'
        $jobPath    = Join-Path $WorkDir 'job-scheduled.json'
        $newVer = Get-DUVersionFromText $WorkerText
        $oldText = if (Test-Path $workerPath) { Get-Content $workerPath -Raw -Encoding UTF8 } else { '' }
        $oldVer = if ($oldText) { Get-DUVersionFromText $oldText } else { '' }
        $oldJob = if (Test-Path $jobPath) { (Get-Content $jobPath -Raw -Encoding UTF8).Trim() } else { '' }
        $task   = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        # ab v5.8: nie auf eine ältere Version zurückfallen (z. B. veraltetes Paket auf der GPO-Freigabe, während der Server schon neuer verteilt hat)
        $nv = $null; $ov = $null; [void][version]::TryParse($newVer, [ref]$nv); [void][version]::TryParse($oldVer, [ref]$ov)
        if (-not $Force -and $nv -and $ov -and $ov -gt $nv) {
            $steps.Add("installierter Worker v$oldVer ist neuer als die Quelle v$newVer - bleibt")
            $WorkerText = $oldText; $newVer = $oldVer
        }
        $out.Version = $newVer; $out.PreviousVersion = $oldVer

        $job = $JobJson | ConvertFrom-Json
        $s = $job.Schedule
        $wantTask = [bool]($s -and $s.Enabled)

        # Inhalt statt nur Versionsnummer vergleichen: beschädigte oder veränderte Worker.ps1 wird repariert
        $sameWorker = $oldText -and ($oldText.Trim() -replace "`r", '') -eq ($WorkerText.Trim() -replace "`r", '')
        $taskOk = $true
        if ($wantTask) {
            if (-not $task) { $taskOk = $false }
            elseif ([string]$task.Actions[0].Arguments -notlike "*$workerPath*") { $taskOk = $false; $steps.Add('Task zeigte auf einen anderen Pfad') }
            elseif ($task.State -eq 'Disabled') { Enable-ScheduledTask -TaskName $taskName | Out-Null; $steps.Add('deaktivierten Task wieder aktiviert') }
        } elseif ($task) { $taskOk = $false }

        if (-not $Force -and $sameWorker -and $oldJob -eq $JobJson.Trim() -and $taskOk) {
            $out.Action = 'UpToDate'
        }
        else {
            $stage = 'Dateien schreiben'
            $utf8 = New-Object System.Text.UTF8Encoding($true)
            Write-DUFileSafe $workerPath $WorkerText $utf8
            Write-DUFileSafe $jobPath $JobJson $utf8
            Write-DUFileSafe (Join-Path $WorkDir 'version.txt') $newVer ([Text.Encoding]::ASCII)
            if ((Get-DUVersionFromText (Get-Content $workerPath -Raw -Encoding UTF8)) -ne $newVer) { throw 'Worker.ps1 wurde nicht korrekt geschrieben (Virenschutz/Überwachter Ordnerzugriff?).' }

            $stage = 'Task registrieren'
            if ($wantTask) {
                $days = @($s.DaysOfWeek)
                $tp = @{ Weekly = $true; DaysOfWeek = $days; At = [datetime]::ParseExact([string]$s.Time, 'HH:mm', $null) }
                if ([int]$s.RandomDelayMinutes -gt 0) { $tp.RandomDelay = New-TimeSpan -Minutes ([int]$s.RandomDelayMinutes) }
                $trigger = New-ScheduledTaskTrigger @tp
                $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
                    -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$workerPath`" -WorkDir `"$WorkDir`" -Scheduled"
                $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
                $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                    -ExecutionTimeLimit (New-TimeSpan -Hours 4) -MultipleInstances IgnoreNew
                Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
                    -Description 'DomainUpdate: Windows- und Third-Party-Updates (geplanter Lauf)' -Force | Out-Null
                # Nachprüfung
                $chk = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
                if (-not $chk) { throw 'Geplanter Task wurde nicht angelegt.' }
                if ($chk.State -eq 'Disabled') { Enable-ScheduledTask -TaskName $taskName | Out-Null }
            }
            elseif ($task) {
                Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
            }
            $out.Action = if (-not $oldVer) { 'Installed' } elseif ($oldVer -eq $newVer -and -not $sameWorker -and -not $Force) { 'Repaired' } else { 'Updated' }
        }
        $out.Schedule = if ($wantTask) { '{0} {1} ({2}, +bis {3} min)' -f (@($s.DaysOfWeek) -join ','), $s.Time, $(if ($job.ScanOnly) { 'Scan' } else { 'Install' }), $s.RandomDelayMinutes } else { 'kein Zeitplan' }

        # Ausführungsrichtlinie per GPO (MachinePolicy/UserPolicy) hebelt -ExecutionPolicy Bypass aus
        $stage = 'Ausführungsrichtlinie'
        try {
            $mp = Get-ExecutionPolicy -Scope MachinePolicy
            if ($mp -in 'AllSigned', 'RemoteSigned', 'Restricted') { $steps.Add("Hinweis: Ausführungsrichtlinie per GPO = $mp, der Worker läuft dann nur signiert (Sicherheit > Skripte signieren)") }
        } catch { }
    }
    catch {
        $out.Action = 'Failed'
        $out.Error = "[$stage] $($_.Exception.Message)"
        $m = $_.Exception.Message
        $out.Hint = switch -Regex ($m) {
            'Zugriff verweigert|Access is denied|0x80070005' { 'Zugriff verweigert: Konto ist auf dem Client kein lokaler Administrator oder Virenschutz/Überwachter Ordnerzugriff blockiert.'; break }
            'Speicherplatz|disk|0x80070070'                    { 'Speicherplatz auf dem Client freigeben (Hygiene > Temp leeren).'; break }
            'Aufgabenplanung|Schedule|Task'                    { 'Dienst Aufgabenplanung prüfen (services.msc) und den Rechner ggf. neu starten.'; break }
            default                                            { '' }
        }
    }
    $out.Steps = @($steps)
    # immer lokal protokollieren (auch bei Verteilung per WinRM), damit der Verlauf am Client nachvollziehbar ist
    try {
        $logDir = 'C:\ProgramData\DomainUpdate-Setup'
        New-Item -ItemType Directory -Path $logDir -Force -ErrorAction SilentlyContinue | Out-Null
        Add-Content -Path (Join-Path $logDir 'install.log') -Encoding UTF8 -Value ('{0:yyyy-MM-dd HH:mm:ss} {1} v{2} (vorher {3}) {4} {5} {6}' -f (Get-Date), $out.Action, $out.Version, $out.PreviousVersion, $out.Schedule, (@($steps) -join '; '), $out.Error)
    } catch { }
    [pscustomobject]$out
}

if ($LibraryOnly) { return }

# --- Direkter Aufruf (GPO / Freigabe) -------------------------------------------
if (-not $SourceDir) {
    $SourceDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
}
if ($Remove) {
    $r = Install-DUClientCore -WorkDir $WorkDir -Remove
}
else {
    $missing = @('Worker.ps1', 'job-scheduled.json' | Where-Object { -not (Test-Path (Join-Path $SourceDir $_)) })
    if ($missing) {
        $r = [pscustomobject]@{ ComputerName = $env:COMPUTERNAME; Action = 'Failed'; Version = ''; PreviousVersion = ''; Schedule = ''
                                Error = "Auf der Freigabe fehlt: $($missing -join ', ') ($SourceDir). Computerkonto braucht Leserecht auf Freigabe und Ordner."; Hint = ''; Steps = @() }
        try { Add-Content -Path 'C:\ProgramData\DomainUpdate-Setup\install.log' -Value ('{0:yyyy-MM-dd HH:mm:ss} Failed {1}' -f (Get-Date), $r.Error) -Encoding UTF8 } catch { }
    }
    else {
        $workerText = Get-Content (Join-Path $SourceDir 'Worker.ps1') -Raw -Encoding UTF8
        $jobJson    = Get-Content (Join-Path $SourceDir 'job-scheduled.json') -Raw -Encoding UTF8
        $r = Install-DUClientCore -WorkerText $workerText -JobJson $jobJson -WorkDir $WorkDir -Force:$Force
    }
}
$r
if ($r.Action -eq 'Failed') { exit 1 }
