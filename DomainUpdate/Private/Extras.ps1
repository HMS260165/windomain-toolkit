# =============================================================================
# DomainUpdate - Erweiterungen v3.6: Sicherheitsampel, Lizenzen/Garantie, Ereignisse, Änderungserkennung,
# Benachrichtigung allgemein, zeitgesteuerte Dokumentation
# =============================================================================

function Send-DUMessage {
    <#
    .SYNOPSIS  Allgemeine Benachrichtigung an Teams (Notify.TeamsWebhook) und/oder per Mail (Reporting.SmtpServer/MailTo).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Title, [string[]]$Lines = @(), [string[]]$Attachments, [string[]]$MailTo, [hashtable]$Config, [switch]$NoTeams)
    $cfg = if ($Config) { $Config } else { Import-DUConfig }
    $n = $cfg.Notify; $r = $cfg.Reporting; $sent = @()
    if (-not $NoTeams -and $n.TeamsWebhook) {
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            $body = @(@{ type = 'TextBlock'; text = $Title; weight = 'Bolder'; size = 'Medium'; wrap = $true })
            if ($Lines) { $body += @{ type = 'TextBlock'; text = (($Lines | Select-Object -First 40) -join "`n`n"); wrap = $true } }
            $card = @{ type = 'message'; attachments = @(@{ contentType = 'application/vnd.microsoft.card.adaptive'
                       content = @{ '$schema' = 'http://adaptivecards.io/schemas/adaptive-card.json'; type = 'AdaptiveCard'; version = '1.4'; body = $body } }) }
            $ip = @{ Uri = $n.TeamsWebhook; Method = 'Post'; ContentType = 'application/json; charset=utf-8'; Body = [Text.Encoding]::UTF8.GetBytes(($card | ConvertTo-Json -Depth 12)); UseBasicParsing = $true; ErrorAction = 'Stop' }
            if ($cfg.Vulnerability.Proxy) { $ip.Proxy = $cfg.Vulnerability.Proxy; $ip.ProxyUseDefaultCredentials = $true }
            Invoke-RestMethod @ip | Out-Null; $sent += 'Teams'
        } catch { Write-DULog "Teams: $($_.Exception.Message)" 'WARN' }
    }
    $to = if ($MailTo) { $MailTo } else { @($r.MailTo) }
    if ($r.SmtpServer -and @($to | Where-Object { $_ }).Count) {
        $html = "<h3>$([Net.WebUtility]::HtmlEncode($Title))</h3><p>" + (($Lines | ForEach-Object { [Net.WebUtility]::HtmlEncode($_) }) -join '<br>') + '</p>'
        $mp = @{ SmtpServer = $r.SmtpServer; From = $r.MailFrom; To = @($to); Subject = $Title; Body = $html; BodyAsHtml = $true; Encoding = 'UTF8'; ErrorAction = 'Stop' }
        if ($r.SmtpPort) { $mp.Port = [int]$r.SmtpPort }; if ($r.SmtpUseSsl) { $mp.UseSsl = $true }
        $att = @($Attachments | Where-Object { $_ -and (Test-Path -LiteralPath $_) }); if ($att) { $mp.Attachments = $att }
        try { Send-MailMessage @mp; $sent += "Mail an $($to -join ', ')" } catch { Write-DULog "Mail: $($_.Exception.Message)" 'WARN' }
    }
    if ($sent) { Write-DULog "Benachrichtigung '$Title' gesendet: $($sent -join ', ')" 'OK' } else { Write-DULog "Benachrichtigung '$Title' nicht gesendet (kein Teams-Webhook bzw. Mailserver/Empfänger konfiguriert)." 'WARN' }
}

# ------------------------------- Garantie -----------------------------------
function Get-DUWarrantyUrl {
    <# .SYNOPSIS  Link zur Garantieabfrage des Herstellers für eine Seriennummer (ohne Hersteller-API). #>
    param([string]$Manufacturer, [string]$Serial)
    $sn = [Uri]::EscapeDataString(([string]$Serial).Trim())
    if (-not $sn -or $Serial -match '(?i)^(to be filled|default|system serial|none|0+)$') { return '' }
    switch -Regex ([string]$Manufacturer) {
        '(?i)dell'                { "https://www.dell.com/support/home/de-de/product-support/servicetag/$sn"; break }
        '(?i)lenovo'              { "https://pcsupport.lenovo.com/de/de/search?query=$sn"; break }
        '(?i)hewlett|^hp'         { 'https://support.hp.com/de-de/check-warranty'; break }
        '(?i)fujitsu'             { 'https://support.ts.fujitsu.com/IndexWarranty.asp?lng=de'; break }
        '(?i)microsoft'           { 'https://mybusinessservice.surface.com/'; break }
        '(?i)acer'                { 'https://www.acer.com/de-de/support'; break }
        '(?i)asus'                { 'https://www.asus.com/de/support/warranty-status-inquiry/'; break }
        '(?i)terra|wortmann'      { 'https://www.wortmann.de/de-de/profile/service/garantieabfrage.aspx'; break }
        '(?i)vmware|qemu|virtual|xen|innotek' { ''; break }
        default                   { '' }
    }
}

# ---------------------------- Sicherheitsampel ------------------------------
$script:DUP1Days = 3   # so lange bleiben kritische Updates (P1) gelb. Dieselbe Frist steht im Portal von Toolkit Plus (P1_DAYS)
function Get-DUP1RedDate($Since, [datetime]$Now = (Get-Date)) {
    # Zeitpunkt, ab dem offene P1-Updates rot sind, solange er in der Zukunft liegt. Nichts = schon rot, auch wenn der Beginn unbekannt ist
    if (-not $Since) { return }
    try { $t = [datetime]$Since } catch { return }
    if ($t -gt $Now.AddDays(1)) { return }
    $due = $t.AddDays($script:DUP1Days); if ($due -gt $Now) { $due }
}
function Get-DUSecurityRating {
    # Ampel aus einem Systemdetail-Objekt (+ optional Compliance-Zeile mit offenen Updates)
    param($o, $Comp, [switch]$Exposed)   # Exposed: aus dem Internet erreichbar, dann gibt es für kritische Updates keine Frist
    $red = @(); $yellow = @()
    $s = $o.Security; $e = $o.Events
    if ($s) {
        if ($s.BitLocker -in 'Off', '0') { $red += 'BitLocker aus (Systemlaufwerk)' } elseif ($s.BitLocker -notin 'On', '1') { $yellow += "BitLocker: $($s.BitLocker)" }
        $fremdAv = @(Get-DUForeignAv $s.AvProducts)   # Defender selbst steht auf Clients immer in der Liste und zählt hier nicht
        if ($s.DefenderRealtime -eq $false -and -not $fremdAv) { $red += 'Echtzeitschutz aus' }
        elseif ($null -eq $s.DefenderRealtime -and -not $fremdAv) { $yellow += 'Virenschutz nicht ermittelbar' }
        # Läuft ein anderer Virenschutz statt Defender, altern dessen Signaturen ohne Folgen
        if ($fremdAv -and $s.DefenderRealtime -ne $true) { }
        elseif ($null -ne $s.SignatureAgeDays -and [int]$s.SignatureAgeDays -gt 7) { $red += "Virensignaturen $($s.SignatureAgeDays) Tage alt" } elseif ($null -ne $s.SignatureAgeDays -and [int]$s.SignatureAgeDays -gt 2) { $yellow += "Virensignaturen $($s.SignatureAgeDays) Tage alt" }
        if ($s.FirewallOff -eq $true) { $red += "Firewall aus ($($s.Firewall))" }
        if ($s.SecureBoot -in 'False', $false) { $yellow += 'Secure Boot aus' }
        if ([string]$s.Tpm -like 'nicht*') { $yellow += 'kein TPM' }
        if ([int]$s.LocalAdminCount -gt 3) { $yellow += "$($s.LocalAdminCount) lokale Administratoren" }
        if ($s.PwdNeverExpires) { $yellow += "lokale Konten ohne Kennwortablauf: $($s.PwdNeverExpires)" }
        if ($s.GuestEnabled -eq $true) { $red += 'Gastkonto aktiv' }
        if ($s.Smb1 -eq '1') { $red += 'SMBv1 aktiv' }
        if ($s.UacEnabled -eq $false) { $red += 'UAC aus' }
    }
    else { $yellow += 'keine Sicherheitsdaten (Systemdetails neu erfassen)' }
    if ($o.PSObject.Properties.Name -contains 'WindowsActivated' -and $o.WindowsActivated -eq $false) { $yellow += "Windows nicht aktiviert ($($o.WindowsActivation))" }
    if ($e) {
        if ([int]$e.Bluescreens -gt 0) { $yellow += "$($e.Bluescreens) Bluescreen(s) in $($e.Days) Tagen" }
        if ([int]$e.FailedLogons -gt 50) { $yellow += "$($e.FailedLogons) fehlgeschlagene Anmeldungen" }
    }
    if ($Comp) {
        if ([int]$Comp.PendingP1 -gt 0) {
            $due = if ($Exposed) { $null } else { Get-DUP1RedDate $Comp.P1Since }
            if ($due) { $yellow += "$($Comp.PendingP1) offene P1-Updates, wird rot am $($due.ToString('dd.MM.yyyy HH:mm'))" } else { $red += "$($Comp.PendingP1) offene P1-Updates" }
        }
        elseif ([int]("0$($Comp.Pending)") -gt 0) { $yellow += "$($Comp.Pending) offene Updates/Pakete" }
    }
    if ($o.LastHotfix -match '(\d{4}-\d{2}-\d{2})') { $age = ((Get-Date) - [datetime]$Matches[1]).Days; if ($age -gt 60) { $red += "letztes Windows-Update vor $age Tagen" } elseif ($age -gt 35) { $yellow += "letztes Windows-Update vor $age Tagen" } }
    [pscustomobject]@{ Light = $(if ($red) { 'Rot' } elseif ($yellow) { 'Gelb' } else { 'Grün' }); Reasons = ((@($red) + @($yellow)) -join '; ') }
}

function Get-DUSecurityStatus {
    <#
    .SYNOPSIS  Sicherheitsampel, Lizenzen/Garantie und Ereignisse je Rechner (aus den Systemdetails; -Refresh fragt live ab).
               -Refresh prüft dabei auch auf Angriffe aus dem Internet und falsche Anmeldedaten des DHCP-Servers (LogAnalysis.Intrusion, LogAnalysis.DhcpDns).
    .EXAMPLE   Get-DUSecurityStatus -All | Format-Table Computer, Ampel, Gruende
    #>
    [CmdletBinding()]
    param([string[]]$ComputerName, [switch]$All, [switch]$Refresh, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    $cfg = if ($Config) { $Config } elseif ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $dir = Get-DUSystemDir $cfg
    if ($All -or -not $ComputerName) { $ComputerName = @(Get-ChildItem $dir -Filter *.json -ErrorAction SilentlyContinue | ForEach-Object BaseName) }
    if (-not $ComputerName) { throw 'Keine Systemdetails gespeichert - erst Systemdetails erfassen.' }
    $data = @(if ($Refresh) { Get-DUSystemInfo -ComputerName $ComputerName -Config $cfg -NoSoftware -Credential $Credential } else { Get-DUSystemInfo -ComputerName $ComputerName -Config $cfg -Cached })
    $comp = @{}; try { foreach ($c in @(Get-DUCompliance -Config $cfg)) { $comp[(([string]$c.Computer) -split '\.')[0].ToUpper()] = $c } } catch { }
    $set = Get-DULogAnalysisSettings $cfg
    if ($Refresh) { $have = @($data | Where-Object { $_ -and $_.ComputerName } | ForEach-Object { ([string]$_.ComputerName -split '\.')[0] }); $null = Get-DUExposureFindings -ComputerName @($ComputerName | Where-Object { ($_ -split '\.')[0] -in $have }) -Days $set.Days -Config $cfg -Settings $set -Credential $Credential }
    $exp = Get-DUExposureState $cfg
    if (-not $set.Intrusion -or (Test-DUPlusHost)) { foreach ($k in @($exp.Keys | Where-Object { $_ -like 'A|*' })) { $exp.Remove($k) } }
    if (-not $set.DhcpDns -or (Test-DUPlusHost)) { foreach ($k in @($exp.Keys | Where-Object { $_ -like 'D|*' })) { $exp.Remove($k) } }
    foreach ($o in $data) {
        if (-not $o -or -not $o.ComputerName) { continue }
        $c = $comp[([string]$o.ComputerName).ToUpper()]
        $r = Join-DUExposureLight $o.ComputerName (Get-DUSecurityRating $o $c) $exp
        if ($r.Reasons -like '*aus dem Internet erreichbar*') { $r = Join-DUExposureLight $o.ComputerName (Get-DUSecurityRating $o $c -Exposed) $exp }
        $s = $o.Security; $e = $o.Events; $tx = Get-DUSecurityText $o
        [pscustomobject]@{
            Computer = $o.ComputerName; Ampel = $r.Light; Gruende = $r.Reasons
            BitLocker = $s.BitLocker; Echtzeitschutz = $s.DefenderRealtime; SignaturAlterTage = $s.SignatureAgeDays; Virenschutz = $tx.Virenschutz
            Firewall = $s.Firewall; SecureBoot = $s.SecureBoot; TPM = $s.Tpm; LokaleAdmins = $s.LocalAdmins; KennwortLaeuftNieAb = $tx.KennwortNieAb
            SMBv1 = $tx.Smb1; RDP = $s.RdpEnabled; LAPS = $s.LapsInstalled
            OffeneUpdates = $(if ($c) { $c.Pending } else { '' }); LetzterHotfix = $o.LastHotfix
            WindowsAktivierung = $o.WindowsActivation; OEMKeyImBios = $o.OemKeyInBios; Office = $tx.Office
            Hersteller = $o.Manufacturer; Modell = $o.Model; Seriennummer = $o.SerialNumber; BIOSDatum = $o.BiosDate; OSInstalliert = $o.OSInstallDate
            Garantie = (Get-DUWarrantyUrl -Manufacturer $o.Manufacturer -Serial $o.SerialNumber)
            Systemfehler = $e.SystemErrors; Anwendungsfehler = $e.AppErrors; Bluescreens = $e.Bluescreens; UnerwartetAus = $e.UnexpectedShutdowns; StromAus41 = $e.KernelPower41
            FehlAnmeldungen = $e.FailedLogons; FehlAnmeldungenTop = $e.FailedLogonTop; EreignisTage = $e.Days
            Stand = $o.Collected
        }
    }
}

function Export-DUSecurityReport {
    <#
    .SYNOPSIS  Bericht Sicherheitsampel + Lizenzen/Garantie + Ereignisse als HTML/PDF/CSV.
    .EXAMPLE   Export-DUSecurityReport -All -Format Html,Pdf -Open
    #>
    [CmdletBinding()]
    param([string[]]$ComputerName, [switch]$All, [switch]$Refresh, [ValidateSet('Html', 'Pdf', 'Csv')][string[]]$Format = @('Html', 'Csv'), [string]$Path, [switch]$Open,
          [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    $cfg = if ($Config) { $Config } elseif ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $rows = @(Get-DUSecurityStatus -ComputerName $ComputerName -All:$All -Refresh:$Refresh -Config $cfg -Credential $Credential | Sort-Object @{ e = { @{ Rot = 0; Gelb = 1; 'Grün' = 2 }[$_.Ampel] } }, Computer)
    if (-not $Path) { $Path = Join-Path $cfg.Reporting.OutputPath ("Sicherheit_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmm')) }
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    $files = @()
    if ('Csv' -in $Format) { $f = Join-Path $Path 'Sicherheit.csv'; $rows | Export-Csv -Path $f -Delimiter ';' -NoTypeInformation -Encoding UTF8; $files += $f }
    if ('Html' -in $Format -or 'Pdf' -in $Format) {
        $enc = { param($t) [Net.WebUtility]::HtmlEncode([string]$t) }
        $col = @{ 'Rot' = '#EF9A9A'; 'Gelb' = '#FFE082'; 'Grün' = '#C8E6C9' }
        $cnt = { param($l) @($rows | Where-Object Ampel -eq $l).Count }
        $sb = New-Object Text.StringBuilder
        [void]$sb.Append(@"
<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>Sicherheit, Lizenzen und Ereignisse</title><style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222;font-size:13px}h1{color:#1f4e79}h2{background:#1f4e79;color:#fff;padding:6px 10px;margin-top:28px}
table{border-collapse:collapse;margin:6px 0 12px}td,th{border:1px solid #ccc;padding:3px 7px;text-align:left;vertical-align:top}th{background:#eef3f8}.m{color:#777}
.kpi span{display:inline-block;padding:8px 16px;margin-right:8px;border-radius:4px;font-size:16px;font-weight:600}
@media print{body{margin:0;font-size:10px}table{font-size:9px}tr{page-break-inside:avoid}h2{page-break-before:always}td,span,th{print-color-adjust:exact;-webkit-print-color-adjust:exact}}@page{size:A4 landscape;margin:10mm}
</style></head><body><h1>Sicherheit, Lizenzen und Ereignisse</h1><p class="m">Erstellt $(Get-Date -Format 'dd.MM.yyyy HH:mm') mit DomainUpdate - $($rows.Count) Rechner (Stand der jeweiligen Systemdetails)</p>
<p class="kpi"><span style="background:#EF9A9A">Rot $(& $cnt 'Rot')</span><span style="background:#FFE082">Gelb $(& $cnt 'Gelb')</span><span style="background:#C8E6C9">Grün $(& $cnt 'Grün')</span></p>
<h2 style="page-break-before:avoid">Sicherheitsampel</h2><table><tr><th>Computer</th><th>Ampel</th><th>Gründe</th><th>BitLocker</th><th>Virenschutz</th><th>Echtzeit</th><th>Signaturen</th><th>Firewall</th><th>Secure Boot</th><th>Lokale Admins</th><th>Offene Updates</th></tr>
"@)
        foreach ($r in $rows) { [void]$sb.Append("<tr><td>$(& $enc $r.Computer)</td><td style='background:$($col[$r.Ampel]);font-weight:600'>$(& $enc $r.Ampel)</td><td>$(& $enc $r.Gruende)</td><td>$(& $enc $r.BitLocker)</td><td>$(& $enc $r.Virenschutz)</td><td>$(if ($r.Echtzeitschutz -eq $true) { 'an' } elseif ($r.Echtzeitschutz -eq $false) { 'aus' } else { 'nicht ermittelbar' })</td><td>$(if ($null -ne $r.SignaturAlterTage) { "$($r.SignaturAlterTage) T." })</td><td>$(& $enc $r.Firewall)</td><td>$(& $enc $r.SecureBoot)</td><td>$(& $enc $r.LokaleAdmins)</td><td>$(& $enc $r.OffeneUpdates)</td></tr>") }
        [void]$sb.Append('</table><h2>Lizenzen und Garantie</h2><table><tr><th>Computer</th><th>Windows-Aktivierung</th><th>OEM-Key im BIOS</th><th>Office</th><th>Hersteller / Modell</th><th>Seriennummer</th><th>BIOS vom</th><th>OS installiert</th><th>Garantie</th></tr>')
        foreach ($r in $rows) { [void]$sb.Append("<tr><td>$(& $enc $r.Computer)</td><td>$(& $enc $r.WindowsAktivierung)</td><td>$(if ($r.OEMKeyImBios) { 'ja' } else { 'nein' })</td><td>$(& $enc $r.Office)</td><td>$(& $enc "$($r.Hersteller) $($r.Modell)")</td><td>$(& $enc $r.Seriennummer)</td><td>$(& $enc $r.BIOSDatum)</td><td>$(& $enc $r.OSInstalliert)</td><td>$(if ($r.Garantie) { "<a href='$(& $enc $r.Garantie)' target='_blank'>prüfen</a>" })</td></tr>") }
        [void]$sb.Append('</table><h2>Ereignisprotokoll</h2><table><tr><th>Computer</th><th>Tage</th><th>Systemfehler</th><th>Anwendungsfehler</th><th>Bluescreens</th><th>Unerwartet aus</th><th>Stromausfall (41)</th><th>Fehlanmeldungen</th><th>häufigste Fehlanmeldungen</th></tr>')
        foreach ($r in $rows) { [void]$sb.Append("<tr><td>$(& $enc $r.Computer)</td><td>$(& $enc $r.EreignisTage)</td><td>$(& $enc $r.Systemfehler)</td><td>$(& $enc $r.Anwendungsfehler)</td><td$(if ([int]("0$($r.Bluescreens)") -gt 0) { " style='background:#FFE082'" })>$(& $enc $r.Bluescreens)</td><td>$(& $enc $r.UnerwartetAus)</td><td>$(& $enc $r.StromAus41)</td><td>$(& $enc $r.FehlAnmeldungen)</td><td>$(& $enc $r.FehlAnmeldungenTop)</td></tr>") }
        [void]$sb.Append('</table></body></html>')
        $html = Join-Path $Path 'Sicherheit.html'
        [IO.File]::WriteAllText($html, $sb.ToString(), (New-Object Text.UTF8Encoding($true)))
        if ('Html' -in $Format) { $files += $html }
        if ('Pdf' -in $Format) {
            $ok = $false
            try { $files += (ConvertTo-DUPdf -HtmlPath $html -PdfPath (Join-Path $Path 'Sicherheit.pdf')).FullName; $ok = $true } catch { Write-DULog "PDF: $($_.Exception.Message)" 'WARN' }
            if ('Html' -notin $Format) { if ($ok) { Remove-Item -LiteralPath $html -Force -ErrorAction SilentlyContinue } else { $files += $html } }
        }
    }
    Write-DULog "Sicherheitsbericht: $($rows.Count) Rechner (Rot $(@($rows | Where-Object Ampel -eq 'Rot').Count), Gelb $(@($rows | Where-Object Ampel -eq 'Gelb').Count)), $(@($files).Count) Dateien in $Path" 'OK'
    if ($Open) { $h = @($files | Where-Object { $_ -like '*.html' })[0]; if (-not $h) { $h = @($files | Where-Object { $_ -like '*.pdf' })[0] }; if ($h) { Start-Process $h } else { Start-Process explorer.exe -ArgumentList "`"$Path`"" } }
    Get-Item $Path
}

# --------------------------- Änderungserkennung -----------------------------
function Get-DUDeviceKey($d) { if ($d.Mac -and $d.Mac -notmatch '^(00-){5}00$') { 'MAC:' + ([string]$d.Mac).ToUpper() } else { 'IP:' + $d.IP } }
function Repair-DUKnownDevice {
    <# Bereinigt known-devices.json: bis v4.8.0 wurde die Liste unter Windows PowerShell 5.1 verschachtelt gespeichert und Freigaben gingen verloren.
       Glättet, entfernt Doppelte je Key (freigegeben gewinnt, Notiz bleibt, frühestes FirstSeen, spätestes LastSeen). Vorher Sicherung known-devices.<Zeit>.bak. #>
    [CmdletBinding()] param([string]$Path, [switch]$PassThru, [hashtable]$Config)
    if (-not $Path) { $Path = Join-Path (Join-Path (Get-DUVulnCacheDir $(if ($Config) { $Config } else { Import-DUConfig })) 'Domain') 'known-devices.json' }
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    $items = @(Read-DUJsonArray -Path $Path | Where-Object { $_.Key })
    $map = [ordered]@{}
    foreach ($i in $items) {
        $k = [string]$i.Key; $e = $map[$k]
        if (-not $e) { $map[$k] = $i; continue }
        if ($i.Approved) { $e.Approved = $true }
        if ($i.Note -and -not $e.Note) { $e | Add-Member -NotePropertyName Note -NotePropertyValue $i.Note -Force }
        try { if ($i.FirstSeen -and (-not $e.FirstSeen -or [datetime]$i.FirstSeen -lt [datetime]$e.FirstSeen)) { $e.FirstSeen = $i.FirstSeen } } catch { }
        try { if ($i.LastSeen -and (-not $e.LastSeen -or [datetime]$i.LastSeen -gt [datetime]$e.LastSeen)) { $e.LastSeen = $i.LastSeen; if ($i.IP) { $e.IP = $i.IP }; if ($i.Name) { $e.Name = $i.Name } } } catch { }
    }
    $list = @($map.Values)
    $clean = ConvertTo-Json -InputObject $list -Depth 4
    if ($list.Count -and ($raw -replace '\s', '') -ne ($clean -replace '\s', '')) {
        Copy-Item -LiteralPath $Path -Destination ($Path -replace '\.json$', ".$(Get-Date -Format yyyyMMdd_HHmmss).bak") -Force
        $clean | Set-Content -LiteralPath $Path -Encoding UTF8
        Write-DULog "Bekannte Geräte bereinigt: $($items.Count) Einträge -> $($list.Count) (Freigaben übernommen)." 'OK'
    }
    if ($PassThru) { $list }
}
function Get-DUKnownDevice {
    <# .SYNOPSIS  Liste aller bisher gesehenen Netzwerkgeräte (Cache\Domain\known-devices.json) mit erstmals/zuletzt gesehen und Freigabe. #>
    [CmdletBinding()] param([string]$ConfigPath, [hashtable]$Config)
    $cfg = if ($Config) { $Config } elseif ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $f = Join-Path (Join-Path (Get-DUVulnCacheDir $cfg) 'Domain') 'known-devices.json'
    Repair-DUKnownDevice -Path $f -PassThru
}
function Set-DUKnownDevice {
    <#
    .SYNOPSIS  Gerät als bekannt/freigegeben markieren und Notiz setzen (dann keine Meldung mehr als "unbekannt").
    .EXAMPLE   Set-DUKnownDevice -Key 'MAC:AA-BB-CC-00-00-09' -Approved -Note 'Drucker Empfang'
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$Key, [switch]$Approved, [string]$Note, [string]$ConfigPath, [hashtable]$Config)
    $cfg = if ($Config) { $Config } elseif ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $f = Join-Path (Join-Path (Get-DUVulnCacheDir $cfg) 'Domain') 'known-devices.json'
    if (-not (Test-Path $f)) { throw 'Noch keine bekannten Geräte - erst einen Netzwerkscan durchführen.' }
    $list = @(Repair-DUKnownDevice -Path $f -PassThru)
    foreach ($k in $Key) {
        $e = @($list | Where-Object { $_.Key -eq $k -or $_.IP -eq $k -or $_.Mac -eq $k })
        foreach ($x in $e) { $x.Approved = [bool]$Approved; if ($PSBoundParameters.ContainsKey('Note')) { $x | Add-Member -NotePropertyName Note -NotePropertyValue $Note -Force } }
        if (-not $e) { Write-DULog "Gerät $k nicht in der Liste." 'WARN' }
    }
    ConvertTo-Json -InputObject @($list) -Depth 4 | Set-Content -Path $f -Encoding UTF8
    Write-DULog "Bekannte Geräte gespeichert ($($Key -join ', '))" 'OK'
}
function Update-DUNetworkChanges {
    # Vergleicht den neuen Scan mit dem letzten und der Liste bekannter Geräte; aktualisiert die Liste; liefert Änderungen.
    param([object[]]$New, [object[]]$Old, [hashtable]$Config, [switch]$NoNotify)
    $dir = Join-Path (Get-DUVulnCacheDir $Config) 'Domain'
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $f = Join-Path $dir 'known-devices.json'
    $known = @{}; $first = -not (Test-Path $f)
    foreach ($k in @(if (-not $first) { Repair-DUKnownDevice -Path $f -PassThru })) { if ($k.Key) { $known[[string]$k.Key] = $k } }
    $now = (Get-Date).ToString('s')
    $live = @($New | Where-Object { $_.Type -notlike '*keine Ping*' })
    $oldMap = @{}; foreach ($o in @($Old | Where-Object { $_.Type -notlike '*keine Ping*' })) { $oldMap[(Get-DUDeviceKey $o)] = $o }
    $chg = New-Object System.Collections.Generic.List[object]
    $add = { param($kind, $d, $detail) $chg.Add([pscustomobject]@{ Kind = $kind; IP = $d.IP; Name = $d.Name; Mac = $d.Mac; Vendor = $d.Vendor; Type = $d.Type; Detail = $detail; Time = $now }) }
    # Ein entferntes Netz liefert MAC-Adressen nur, wenn ein Computer dort scannt. Dasselbe Gerät soll trotzdem dasselbe bleiben (Freigabe, Notiz, Verlauf):
    # gleiche IP und gleicher Name, ohne Namen gleiche erkannte Art. Geräte, von denen nichts weiter bekannt ist, werden nie zugeordnet.
    $same = { param($a, $b) $x = (([string]$a.Name) -split '\.')[0]; $y = (([string]$b.Name) -split '\.')[0]
        if ($x -or $y) { $x -eq $y } else { [string]$a.Type -and [string]$a.Type -notlike 'unbekannt*' -and (([string]$a.Type) -replace ' \(vermutet\)$') -eq (([string]$b.Type) -replace ' \(vermutet\)$') } }
    foreach ($d in $live) {
        $k = Get-DUDeviceKey $d; $ipk = 'IP:' + $d.IP
        if ($k -eq $ipk) {
            if ($known[$k]) { continue }
            $m = @($known.Values | Where-Object { $_.Key -like 'MAC:*' -and $_.IP -eq $d.IP -and (& $same $d $_) } | Sort-Object LastSeen -Descending)[0]
            if ($m) { $d.Mac = [string]$m.Mac; if (-not $d.Vendor) { $d.Vendor = [string]$m.Vendor } }
        }
        elseif (-not $known[$k] -and $known[$ipk] -and (& $same $d $known[$ipk])) {
            $e = $known[$ipk]; $known.Remove($ipk); $e.Key = $k; $e.Mac = $d.Mac; $known[$k] = $e
            if ($oldMap[$ipk]) { $oldMap[$k] = $oldMap[$ipk]; $oldMap.Remove($ipk) }
        }
    }
    $seen = @{}
    foreach ($d in $live) {
        $k = Get-DUDeviceKey $d; $seen[$k] = $true
        $e = $known[$k]
        if (-not $e) {
            $known[$k] = [pscustomobject]@{ Key = $k; Mac = $d.Mac; IP = $d.IP; Name = $d.Name; Vendor = $d.Vendor; Type = $d.Type; FirstSeen = $now; LastSeen = $now; Approved = [bool]($first -or $d.InAD -or $d.Self); Note = '' }
            if (-not $first) { & $add $(if ($d.InAD) { 'Neu (im AD)' } else { 'NEU / unbekannt' }) $d "erstmals gesehen$(if ($d.Vendor) { ", Hersteller $($d.Vendor)" })" }
        }
        else {
            if ($e.IP -ne $d.IP) { & $add 'IP geändert' $d "vorher $($e.IP)" }
            if ($d.Name -and $e.Name -and $e.Name -ne $d.Name) { & $add 'Name geändert' $d "vorher $($e.Name)" }
            $e.IP = $d.IP; if ($d.Name) { $e.Name = $d.Name }; $e.LastSeen = $now; if ($d.Vendor) { $e | Add-Member -NotePropertyName Vendor -NotePropertyValue $d.Vendor -Force }
            if (-not $e.Approved -and -not $d.InAD -and -not $d.Self) { & $add 'unbekannt (nicht freigegeben)' $d "seit $($e.FirstSeen)" }
        }
        $o = $oldMap[$k]
        if ($o) {
            $np = @(([string]$d.OpenPorts) -split '\s*,\s*' | Where-Object { $_ }); $op = @(([string]$o.OpenPorts) -split '\s*,\s*' | Where-Object { $_ })
            $plus = @($np | Where-Object { $op -notcontains $_ }); $minus = @($op | Where-Object { $np -notcontains $_ })
            if ($plus -or $minus) { & $add 'Dienste geändert' $d "$(if ($plus) { "neu offen: $($plus -join ',')" }) $(if ($minus) { "geschlossen: $($minus -join ',')" })".Trim() }
        }
    }
    foreach ($k in $oldMap.Keys) { if (-not $seen.ContainsKey($k)) { & $add 'nicht mehr erreichbar' $oldMap[$k] 'im letzten Scan noch da' } }
    ConvertTo-Json -InputObject @($known.Values) -Depth 4 | Set-Content -Path $f -Encoding UTF8
    # Verlauf
    $hist = Join-Path $dir 'changes.csv'
    if ($chg.Count) { $chg | Export-Csv -Path $hist -Delimiter ';' -NoTypeInformation -Encoding UTF8 -Append }
    if ($first) { Write-DULog "Änderungserkennung: Ausgangsstand mit $($live.Count) Geräten gespeichert (ab dem nächsten Scan werden Änderungen gemeldet)." 'OK' }
    elseif ($chg.Count) {
        Write-DULog "Änderungserkennung: $($chg.Count) Änderungen ($(@($chg | Where-Object Kind -like 'NEU*').Count) neue unbekannte Geräte)" 'WARN'
        $net = $Config.Network
        $notify = @($chg | Where-Object { $_.Kind -like 'NEU*' -or ($net.NotifyAllChanges -and $_.Kind -ne 'unbekannt (nicht freigegeben)') })
        if (-not $NoNotify -and $notify -and -not ($net -and $net.NotifyChanges -eq $false)) {
            Send-DUMessage -Title "$($script:DUProductName): $($notify.Count) Netzwerk-Änderung(en)" -Config $Config -Lines @($notify | ForEach-Object { "$($_.Kind): $($_.IP) $($_.Name) $($_.Mac) $($_.Vendor) - $($_.Type) - $($_.Detail)" })
        }
    }
    else { Write-DULog 'Änderungserkennung: keine Änderungen seit dem letzten Scan.' 'OK' }
    ,$chg.ToArray()
}

# ------------------------ Zeitgesteuerte Dokumentation -----------------------
function Invoke-DUDocumentationRun {
    <#
    .SYNOPSIS  Erzeugt die Dokumentation (Netzwerk & Domäne inkl. Scan, Systemdetails, Sicherheit) und verschickt sie per Mail/Teams.
               Wird vom geplanten Task aufgerufen (Register-DUDocSchedule), geht aber auch von Hand.
    #>
    [CmdletBinding()]
    param([switch]$NoNetworkScan, [switch]$NoSystems, [ValidateSet('Html', 'Pdf', 'Csv', 'Json')][string[]]$Format = @('Html', 'Pdf'), [string[]]$MailTo, [int]$OnlyOnDay = 0,
          [string]$ConfigPath, [hashtable]$Config)
    $cfg = if ($Config) { $Config } elseif ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    if ($OnlyOnDay -gt 0 -and (Get-Date).Day -ne $OnlyOnDay) { Write-DULog "Dokumentation: heute nicht fällig (Tag $OnlyOnDay)."; return }
    $base = Join-Path $cfg.Reporting.OutputPath ("Doku_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmm'))
    New-Item -ItemType Directory -Path $base -Force | Out-Null
    $att = @(); $lines = @()
    try {
        $doc = Get-DUDomainDoc -Config $cfg -NoNetworkScan:$NoNetworkScan
        Export-DUDomainDoc -Config $cfg -Format $Format -Path (Join-Path $base 'Netzwerk_Domaene') | Out-Null
        $att += @(Get-ChildItem (Join-Path $base 'Netzwerk_Domaene') -Filter 'Dokumentation.pdf' -ErrorAction SilentlyContinue | ForEach-Object FullName)
        $lines += "Domäne $($doc.Domain.Name): $(@($doc.Computers).Count) Computer, $(@($doc.Users).Count) Benutzer, $(@($doc.Network).Count) Netzwerkgeräte, $(@($doc.Changes | ForEach-Object { $_ }).Count) Änderungen"
    } catch { $lines += "Netzwerk & Domäne: FEHLER $($_.Exception.Message)"; Write-DULog "Doku: $($_.Exception.Message)" 'ERROR' }
    if (-not $NoSystems) {
        try {
            $pcs = @(Get-ChildItem (Get-DUSystemDir $cfg) -Filter *.json -ErrorAction SilentlyContinue | ForEach-Object BaseName)
            try { $tp = @{ Type = 'All'; ErrorAction = 'Stop' }; if ($cfg.Targets.SearchBase) { $tp.SearchBase = @($cfg.Targets.SearchBase)[0] }
                  $pcs += @(Get-DUTargetComputer @tp -MaxLastLogonDays ([int]$cfg.Targets.MaxLastLogonDays) -ExcludeComputers @($cfg.Targets.ExcludeComputers) | ForEach-Object { if ($_.DNSHostName) { $_.DNSHostName } else { $_.Name } }) } catch { Write-DULog "Doku: AD-Computerliste nicht lesbar ($($_.Exception.Message)) - nur bekannte Systeme" 'WARN' }
            $pcs = @($pcs | Where-Object { $_ } | Group-Object { ($_ -split '\.')[0].ToUpper() } | ForEach-Object { $_.Group | Sort-Object Length -Descending | Select-Object -First 1 })
            if ($pcs) { Get-DUSystemInfo -ComputerName $pcs -Config $cfg | Out-Null }
            Export-DUSystemData -All -Config $cfg -Format $Format -Path (Join-Path $base 'Systemdetails') | Out-Null
            Export-DUSecurityReport -All -Config $cfg -Format $Format -Path (Join-Path $base 'Sicherheit') | Out-Null
            $att += @(Get-ChildItem (Join-Path $base 'Sicherheit') -Filter 'Sicherheit.pdf' -ErrorAction SilentlyContinue | ForEach-Object FullName)
            $sec = @(Get-DUSecurityStatus -All -Config $cfg)
            $lines += "Systeme: $($sec.Count), Ampel Rot $(@($sec | Where-Object Ampel -eq 'Rot').Count) / Gelb $(@($sec | Where-Object Ampel -eq 'Gelb').Count) / Grün $(@($sec | Where-Object Ampel -eq 'Grün').Count)"
        } catch { $lines += "Systemdetails/Sicherheit: FEHLER $($_.Exception.Message)"; Write-DULog "Doku: $($_.Exception.Message)" 'ERROR' }
    }
    $lines += "Ablage: $base"
    $to = if ($MailTo) { $MailTo } elseif ($cfg.Documentation -and $cfg.Documentation.MailTo) { @($cfg.Documentation.MailTo) } else { $null }
    Send-DUMessage -Title "DomainUpdate: Dokumentation $((Get-Date).ToString('MMMM yyyy', [Globalization.CultureInfo]'de-DE'))" -Lines $lines -Attachments $att -MailTo $to -Config $cfg
    Get-Item $base
}
function Register-DUDocSchedule {
    <#
    .SYNOPSIS  Geplanter Task für die automatische Dokumentation: monatlich (Tag des Monats) oder wöchentlich, inkl. Mailversand.
               Konto: -Credential oder -GmsaAccount (wie bei den Ring-Zeitplänen; braucht Adminrechte auf den Clients für die Systemdetails).
    .EXAMPLE   Register-DUDocSchedule -DayOfMonth 1 -Time 06:00 -GmsaAccount 'CONTOSO\gmsa-update$' -MailTo it@firma.de
    #>
    [CmdletBinding()]
    param([int]$DayOfMonth = 1, [ValidateSet('Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday')][string]$Weekly, [string]$Time = '06:00',
          [string[]]$MailTo, [switch]$NoNetworkScan, [switch]$NoSystems, [string[]]$Format = @('Html', 'Pdf'),
          [pscredential]$Credential, [string]$GmsaAccount, [string]$ConfigPath)
    if (-not $Credential -and -not $GmsaAccount) { throw 'Bitte -Credential (Konto mit Adminrechten) oder -GmsaAccount angeben.' }
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $starter = Join-Path (Split-Path $script:ModuleRoot -Parent) 'Start-DomainUpdate.ps1'
    $arg = "-NoProfile -ExecutionPolicy Bypass -File `"$starter`" -Documentation -ConfigPath `"$($cfg._ConfigPath)`" -DocFormat $($Format -join ',')"
    if (-not $Weekly) { $arg += " -DocDay $DayOfMonth" }
    if ($MailTo) { $arg += " -DocMailTo $($MailTo -join ',')" }
    if ($NoNetworkScan) { $arg += ' -DocNoNetworkScan' }; if ($NoSystems) { $arg += ' -DocNoSystems' }
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg
    # monatlich = täglicher Trigger, das Skript läuft nur am gewählten Tag weiter
    $trg = if ($Weekly) { New-ScheduledTaskTrigger -Weekly -DaysOfWeek $Weekly -At $Time } else { New-ScheduledTaskTrigger -Daily -At $Time }
    $set = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 6)
    $tn = 'DomainUpdate-Dokumentation'
    if ($GmsaAccount) { Register-ScheduledTask -TaskName $tn -TaskPath '\DomainUpdate\' -Action $act -Trigger $trg -Settings $set -Principal (New-ScheduledTaskPrincipal -UserId $GmsaAccount -LogonType Password -RunLevel Highest) -Force | Out-Null }
    else { Register-ScheduledTask -TaskName $tn -TaskPath '\DomainUpdate\' -Action $act -Trigger $trg -Settings $set -RunLevel Highest -User $Credential.UserName -Password $Credential.GetNetworkCredential().Password -Force | Out-Null }
    Write-DULog "Task \DomainUpdate\$tn eingerichtet: $(if ($Weekly) { "wöchentlich $Weekly" } else { "monatlich am $DayOfMonth." }) $Time$(if ($MailTo) { ", Mail an $($MailTo -join ', ')" })" 'OK'
}
function Unregister-DUDocSchedule {
    [CmdletBinding()] param()
    Unregister-ScheduledTask -TaskName 'DomainUpdate-Dokumentation' -TaskPath '\DomainUpdate\' -Confirm:$false -ErrorAction SilentlyContinue
    Write-DULog 'Task DomainUpdate-Dokumentation entfernt.' 'OK'
}

# ------------------------------ TeamViewer (v4.3) ------------------------------
function Get-DUTeamViewerId {
    <#
    .SYNOPSIS  TeamViewer-ID eines Rechners per WinRM aus der Registrierung lesen (HKLM\SOFTWARE\TeamViewer bzw. WOW6432Node, Wert ClientID).
               Leer = TeamViewer nicht installiert oder noch ohne ID.
    .EXAMPLE   Get-DUTeamViewerId -ComputerName PC02
    #>
    [CmdletBinding()] param([Parameter(Mandatory)][string[]]$ComputerName, [string]$ConfigPath, [hashtable]$Config)
    $null = Get-DUConfigOrDefault $Config $ConfigPath   # setzt u. a. den WinRM-Port
    $block = {
        $id = $null; $ver = ''
        foreach ($k in 'HKLM:\SOFTWARE\TeamViewer', 'HKLM:\SOFTWARE\WOW6432Node\TeamViewer') {
            $p = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
            if ($p -and $p.ClientID) { $id = [string]$p.ClientID; $ver = [string]$p.Version; break }
        }
        $svc = Get-Service -Name TeamViewer -ErrorAction SilentlyContinue
        [pscustomobject]@{ Id = $id; Version = $ver; Service = $(if ($svc) { [string]$svc.Status } else { '' }) }
    }
    foreach ($r in @(Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $block)) {
        [pscustomobject]@{ ComputerName = $r.ComputerName; TeamViewerId = $(if ($r.Ok) { $r.Data.Id } else { $null }); Version = $(if ($r.Ok) { $r.Data.Version } else { '' }); Service = $(if ($r.Ok) { $r.Data.Service } else { '' }); Error = $r.Error }
    }
}
function Get-DUTeamViewerExe {
    # lokales TeamViewer.exe (für die Verbindung vom Admin-Rechner aus)
    foreach ($p in "$env:ProgramFiles\TeamViewer\TeamViewer.exe", "${env:ProgramFiles(x86)}\TeamViewer\TeamViewer.exe") { if ($p -and (Test-Path $p)) { return $p } }
    $null
}

function New-DURdpFile {
    <#
    .SYNOPSIS  Legt eine RDP-Verbindungsdatei im Benutzerprofil unter AppData an (nicht in "Dokumente"), damit der
               Überwachte Ordnerzugriff (Defender) mstsc.exe beim Speichern nicht blockiert. Gibt den Pfad zurück.
    .EXAMPLE   Start-Process mstsc.exe -ArgumentList "`"$(New-DURdpFile -ComputerName PC01)`""
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ComputerName, [string]$Folder)
    if (-not $Folder) {
        $base = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { [IO.Path]::GetTempPath() }
        $Folder = Join-Path $base 'DomainUpdate\Rdp'
    }
    if ($ComputerName -notmatch '^[A-Za-z0-9._:\-\[\]]+$') { throw "Ungültiger Rechnername: $ComputerName" }
    New-Item -ItemType Directory -Path $Folder -Force | Out-Null
    $file = Join-Path $Folder (($ComputerName -replace '[:\[\]]', '_') + '.rdp')
    if (-not (Test-Path $file)) {
        # nur beim ersten Mal anlegen - danach speichert mstsc Anpassungen (Auflösung, Laufwerke …) in dieser Datei
        $lines = @("full address:s:$ComputerName", 'screen mode id:i:2', 'use multimon:i:0', 'authentication level:i:2',
                   'prompt for credentials:i:0', 'redirectclipboard:i:1', 'redirectprinters:i:0', 'redirectdrives:i:0', 'autoreconnection enabled:i:1')
        Set-Content -Path $file -Value $lines -Encoding Unicode
    }
    $file
}

