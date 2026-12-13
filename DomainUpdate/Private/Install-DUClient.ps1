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

function Install-DUClientCore {
    param(
        [string]$WorkerText,
        [string]$JobJson,
        [string]$WorkDir = 'C:\ProgramData\DomainUpdate',
        [switch]$Remove,
        [switch]$Force
    )
    $taskName = 'DomainUpdate-Scheduled'
    $out = [ordered]@{ ComputerName = $env:COMPUTERNAME; Action = ''; Version = ''; PreviousVersion = ''; Schedule = ''; Error = $null }
    try {
        if ($Remove) {
            foreach ($t in $taskName, 'DomainUpdate-Worker') {
                if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $t -Confirm:$false }
            }
            if (Test-Path $WorkDir) { Remove-Item $WorkDir -Recurse -Force -ErrorAction SilentlyContinue }
            $out.Action = 'Removed'
            return [pscustomobject]$out
        }

        if (-not (Test-Path $WorkDir)) { New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null }
        & icacls.exe $WorkDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null

        $workerPath = Join-Path $WorkDir 'Worker.ps1'
        $jobPath    = Join-Path $WorkDir 'job-scheduled.json'
        $newVer = Get-DUVersionFromText $WorkerText
        $oldVer = if (Test-Path $workerPath) { Get-DUVersionFromText (Get-Content $workerPath -Raw -Encoding UTF8) } else { '' }
        $oldJob = if (Test-Path $jobPath) { (Get-Content $jobPath -Raw -Encoding UTF8).Trim() } else { '' }
        $task   = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        $out.Version = $newVer; $out.PreviousVersion = $oldVer

        $job = $JobJson | ConvertFrom-Json
        $s = $job.Schedule
        $wantTask = [bool]($s -and $s.Enabled)

        if (-not $Force -and $oldVer -eq $newVer -and $oldJob -eq $JobJson.Trim() -and ([bool]$task -eq $wantTask)) {
            $out.Action = 'UpToDate'
        }
        else {
            Set-Content -Path $workerPath -Value $WorkerText -Encoding UTF8
            Set-Content -Path $jobPath -Value $JobJson -Encoding UTF8
            Set-Content -Path (Join-Path $WorkDir 'version.txt') -Value $newVer -Encoding ASCII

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
            }
            elseif ($task) {
                Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
            }
            $out.Action = if (-not $oldVer) { 'Installed' } else { 'Updated' }
        }
        $out.Schedule = if ($wantTask) { '{0} {1} ({2}, +bis {3} min)' -f (@($s.DaysOfWeek) -join ','), $s.Time, $(if ($job.ScanOnly) { 'Scan' } else { 'Install' }), $s.RandomDelayMinutes } else { 'kein Zeitplan' }
    }
    catch {
        $out.Action = 'Failed'
        $out.Error = $_.Exception.Message
    }
    [pscustomobject]$out
}

if ($LibraryOnly) { return }

# --- Direkter Aufruf (GPO / Freigabe) -------------------------------------------
if (-not $SourceDir) {
    $SourceDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
}
$logDir = 'C:\ProgramData\DomainUpdate-Setup'
New-Item -ItemType Directory -Path $logDir -Force -ErrorAction SilentlyContinue | Out-Null
$log = Join-Path $logDir 'install.log'

if ($Remove) {
    $r = Install-DUClientCore -WorkDir $WorkDir -Remove
}
else {
    $workerText = Get-Content (Join-Path $SourceDir 'Worker.ps1') -Raw -Encoding UTF8
    $jobJson    = Get-Content (Join-Path $SourceDir 'job-scheduled.json') -Raw -Encoding UTF8
    $r = Install-DUClientCore -WorkerText $workerText -JobJson $jobJson -WorkDir $WorkDir -Force:$Force
}
$line = '{0:yyyy-MM-dd HH:mm:ss} {1} v{2} (vorher {3}) {4} {5}' -f (Get-Date), $r.Action, $r.Version, $r.PreviousVersion, $r.Schedule, $r.Error
Add-Content -Path $log -Value $line -Encoding UTF8
$r
if ($r.Action -eq 'Failed') { exit 1 }
