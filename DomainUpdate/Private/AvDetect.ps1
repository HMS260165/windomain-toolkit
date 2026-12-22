# =============================================================================
# Virenschutz erkennen (Clients und Server) und Sicherheitsangaben als Text
# =============================================================================
# Windows Server hat kein Sicherheitscenter (root\SecurityCenter2 fehlt dort). Ohne dessen Angaben werden Microsoft Defender
# über Get-MpComputerStatus bzw. den Dienst WinDefend und andere Produkte über ihre Dienste und Filtertreiber erkannt.
# Der Block läuft auf dem Zielcomputer und wird von Add-DUAvDetection in die Sammelblöcke eingesetzt.
$script:AvDetectBlock = {
    $avScan = {
        param($Mp)
        $list = @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.displayName } | Where-Object { $_ })
        $svc = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)
        if (-not @($list | Where-Object { $_ -match '\bDefender\b' })) {
            $wd = @($svc | Where-Object { $_.Name -eq 'WinDefend' })[0]
            if ($Mp -and $Mp.AMServiceEnabled) {
                $m = [string]$Mp.AMRunningMode
                $list += 'Microsoft Defender Antivirus' + $(if ($m -match 'Passive') { ' (passiver Modus)' } elseif ($m -match 'EDR') { ' (EDR-Blockmodus)' } else { '' })
            }
            elseif ($wd -and $wd.State -eq 'Running') { $list += 'Microsoft Defender Antivirus (Dienst läuft, Status nicht lesbar)' }
            elseif ($wd) { $list += 'Microsoft Defender Antivirus (Dienst beendet)' }
        }
        if (-not @($list | Where-Object { $_ -notmatch '\bDefender\b' })) {
            $known = [ordered]@{
                'ESET' = '^ekrn$'; 'Sophos' = '^(SAVService|Sophos (Endpoint Defense|File Scanner)( Service)?)$'; 'Bitdefender' = '^(EPSecurityService|EPProtectedService|VSSERV)$'
                'Kaspersky' = '^(AVP(\d|\.|$)|kavfs$)'; 'Trend Micro' = '^(ntrtscan|TmCCSF|ds_agent)$'; 'Symantec Endpoint Protection' = '^SepMasterService$'; 'Trellix / McAfee' = '^(McShield|mfemms|mfetp)$'
                'SentinelOne' = '^SentinelAgent$'; 'CrowdStrike Falcon' = '^CSFalconService$'; 'G DATA' = '^(AVKWCtl|AVKProxy)$'; 'Avast' = '^avast! Antivirus$'; 'AVG' = '^AVG Antivirus$'
                'Avira' = '^AntiVirService$'; 'WithSecure / F-Secure' = '^(fshoster|fsulhoster)$'; 'Webroot' = '^WRSVC$'; 'Panda / WatchGuard' = '^(NanoServiceMain|PSUAService)$'
                'Cylance' = '^CylanceSvc$'; 'Palo Alto Cortex XDR' = '^cyserver$'
            }
            $hit = $false
            foreach ($k in $known.Keys) {
                $x = @($svc | Where-Object { $_.Name -match $known[$k] })
                if ($x) { $hit = $true; $list += $k + $(if (@($x | Where-Object { $_.State -eq 'Running' })) { '' } else { ' (Dienst beendet)' }) }
            }
            if (-not $hit) {
                # unbekanntes Produkt: laufender Dateisystem-Filtertreiber aus der Gruppe "Anti-Virus", Hersteller aus der Treiberdatei
                $drv = @(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\*' -Name Group -ErrorAction SilentlyContinue | Where-Object { $_.Group -eq 'FSFilter Anti-Virus' } | ForEach-Object { $_.PSChildName })
                if ($drv) {
                    $list += @(Get-CimInstance Win32_SystemDriver -Filter "State='Running'" -ErrorAction SilentlyContinue | Where-Object { $_.Name -in $drv } | ForEach-Object {
                        $co = ''; try { $co = [string](Get-Item -LiteralPath (([string]$_.PathName) -replace '^\\\?\?\\', '' -replace '^\\SystemRoot', $env:SystemRoot) -ErrorAction Stop).VersionInfo.CompanyName } catch { }
                        if ($co -notmatch 'Microsoft' -and $_.Name -notmatch '^(WdFilter|MpFilter|MpKsl)') { "$(if ($co) { $co.Trim() } else { $_.Name }) (nur Filtertreiber erkannt)" }
                    } | Select-Object -Unique)
                }
            }
        }
        @($list | Select-Object -Unique)
    }
}

function Add-DUAvDetection([scriptblock]$Block) {
    # setzt $avScan an der Marke im Sammelblock ein (der Block läuft auf dem Zielcomputer und kennt das Modul nicht)
    $mark = '#<AV-ERKENNUNG>#'; $t = $Block.ToString()
    if ($t.IndexOf($mark) -lt 0) { throw "Marke $mark fehlt im Sammelblock." }
    [scriptblock]::Create($t.Replace($mark, $script:AvDetectBlock.ToString()))
}

function Get-DUForeignAv($Products) {
    # aktive Produkte anderer Hersteller. \b, damit "Bitdefender" nicht als Microsoft Defender gilt
    @(@($Products) | ForEach-Object { ([string]$_) -split ',\s+' } | Where-Object { $_ -and $_ -notmatch '\bDefender\b|\(Dienst beendet\)|\(nur Filtertreiber erkannt\)' })
}

function Get-DUSecurityText {
    # Angaben aus den Systemdetails als Anzeigetext, nie leer: "keine" (geprüft, nichts gefunden) und "nicht ermittelbar" sind unterscheidbar
    param($o)
    $na = 'nicht ermittelbar'; $s = $o.Security
    $has = { param($x, [string]$n) [bool]($x -and $x.PSObject.Properties[$n]) }
    $r = [ordered]@{}
    $av = if ($s -and $s.AvProducts) { [string]$s.AvProducts } else { @(@($o.Antivirus) | Where-Object { $_ }) -join ', ' }
    $r.Virenschutz = if ($av) { $av } elseif ($s -and $null -ne $s.DefenderRealtime) { 'Microsoft Defender Antivirus' } elseif (& $has $s 'LocalAccounts') { 'kein Produkt erkannt' } else { $na }
    $r.Echtzeitschutz = if (-not $s -or $null -eq $s.DefenderRealtime) { $na } else { "$(if ($s.DefenderRealtime -eq $true) { 'ja' } else { 'nein' })$(if ($null -ne $s.SignatureAgeDays) { ", Signaturen $($s.SignatureAgeDays) Tage alt" }) (Dienst: $(if ($null -eq $s.DefenderService) { $na } elseif ($s.DefenderService) { 'läuft' } else { 'aus' }))" }
    $dc = (& $has $s 'IsDC') -and $s.IsDC -eq $true
    $noAcc = -not (& $has $s 'LocalAccounts') -or [int]$s.LocalAccounts -eq 0      # jeder Computer außer DCs hat mindestens Administrator und Gast
    $r.KennwortNieAb = if ($s -and $s.PwdNeverExpires) { [string]$s.PwdNeverExpires } elseif ($dc) { 'entfällt (Domänencontroller hat keine lokalen Konten)' } elseif ($noAcc) { $na } else { 'keine Konten' }
    $r.Gastkonto = if ($s -and $s.GuestEnabled -eq $true) { 'ja' } elseif ($dc) { 'entfällt (Domänencontroller hat keine lokalen Konten)' } elseif ($noAcc -and (& $has $s 'LocalAccounts')) { $na } elseif ($s) { 'nein' } else { $na }
    $r.Smb1 = switch ([string]$s.Smb1) { '1' { 'aktiv' } '0' { 'aus' } default { $na } }
    $of = @(@($o.Office) | Where-Object { $_ }) -join '; '
    $r.Office = if ($of) { $of } elseif ((& $has $o 'Office') -and @(@($o.Licenses) | Where-Object { $_ })) { 'nicht installiert' } else { $na }
    [pscustomobject]$r
}
