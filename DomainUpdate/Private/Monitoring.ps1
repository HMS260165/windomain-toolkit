# =============================================================================
# DomainUpdate v4.7 - Überwachung: ablaufende Zertifikate, Datensicherung, Update-Priorisierung (KEV/EPSS) als Übersicht.
# Nur lesen. Links zu Microsoft Learn bzw. Hersteller (per Websuche geprüft, 13.12.2026).
# =============================================================================

$script:DUMonDocs = @{
    CertCa    = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/renew-root-ca-certificate'
    Cert      = 'https://learn.microsoft.com/en-us/windows/win32/seccrypto/certification-authority-renewal'
    Wsb       = 'https://learn.microsoft.com/en-us/powershell/module/windowsserverbackup'
    Veeam     = 'https://helpcenter.veeam.com/docs/agentforwindows/userguide/appendix_events.html'
    VeeamVbr  = 'https://helpcenter.veeam.com/docs/vbr/events/event_190.html'
    Vss       = 'https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service'
    FileHistory = 'https://support.microsoft.com/windows/file-history-in-windows-5de0e203-ebae-05ab-db85-d5aa0a199255'
    Aip       = 'https://www.actiphy.com/en-eu/support/'
    WinBackup = 'https://support.microsoft.com/windows/back-up-your-windows-pc-87a81f8a-78fa-456e-b521-ac0560e32338'
    Kev       = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'
}

function Get-DUMonitorSettings([hashtable]$Config) {
    $s = @{ CertWarnDays = 30; CertInfoDays = 60; Urls = @(); BackupMaxHours = 26; BackupHost = ''; BackupSkipFreeDays = $true; HolidayRegion = 'NW'; FreeDays = @('24.12.', '31.12.'); ShadowMaxHours = 48; RunDays = 30 }
    if ($Config -and $Config.Monitoring) { foreach ($k in @($Config.Monitoring.Keys)) { $s[$k] = $Config.Monitoring[$k] } }
    $s
}

# ------------------------------ Zertifikate ------------------------------
$script:CertStoreBlock = {
    param([bool]$IncludeUser)
    $out = @()
    $stores = @('My', 'Remote Desktop', 'WebHosting'); if ($IncludeUser) { $stores += 'Benutzer' }   # Lokal-Update-Tool: auch persönliche Zertifikate des angemeldeten Kontos
    foreach ($st in $stores) {
        $p = if ($st -eq 'Benutzer') { 'Cert:\CurrentUser\My' } else { "Cert:\LocalMachine\$st" }
        if (-not (Test-Path $p)) { continue }
        foreach ($c in @(Get-ChildItem $p -ErrorAction SilentlyContinue)) {
            if ($st -eq 'Benutzer' -and -not $c.HasPrivateKey) { continue }
            $eku = @(); try { $eku = @($c.EnhancedKeyUsageList | ForEach-Object { [string]$_.FriendlyName }) } catch { }
            $tpl = ''; try { $ext = $c.Extensions | Where-Object { $_.Oid.Value -in '1.3.6.1.4.1.311.21.7', '1.3.6.1.4.1.311.20.2' } | Select-Object -First 1; if ($ext) { $tpl = ($ext.Format($false) -replace 'Template=', '' -split ',')[0] } } catch { }
            $isCa = $false; try { $bc = $c.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' } | Select-Object -First 1; if ($bc) { $isCa = [bool]$bc.CertificateAuthority } } catch { }
            $out += [pscustomobject]@{ Store = $st; Subject = [string]$c.Subject; Issuer = [string]$c.Issuer; NotAfter = $c.NotAfter; NotBefore = $c.NotBefore; Thumbprint = [string]$c.Thumbprint
                                       HasKey = [bool]$c.HasPrivateKey; Eku = ($eku -join ', '); Template = $tpl; IsCa = $isCa; Dns = (@($c.DnsNameList | ForEach-Object { [string]$_ }) -join ', ') }
        }
    }
    $out
}
function Get-DUCertificateFindings {
    <# Bewertet Zertifikate (testbar). Ein abgelaufenes Zertifikat zählt nicht, wenn es für denselben Namen ein neueres gültiges gibt. #>
    param([object[]]$Certs, [hashtable]$Settings, [datetime]$Now = (Get-Date))
    if (-not $Settings) { $Settings = Get-DUMonitorSettings $null }
    $all = @($Certs)
    foreach ($c in $all) {
        $days = [int]([datetime]$c.NotAfter - $Now).TotalDays
        $newer = @($all | Where-Object { $_.Quelle -eq $c.Quelle -and $_.Subject -eq $c.Subject -and $_.Thumbprint -ne $c.Thumbprint -and [datetime]$_.NotAfter -gt [datetime]$c.NotAfter -and [datetime]$_.NotAfter -gt $Now.AddDays([int]$Settings.CertWarnDays) })
        $amp = 'Grün'; $rec = ''
        if ($newer) { $amp = 'Info'; $rec = "Ersetzt durch ein neueres Zertifikat (gültig bis $(([datetime]$newer[0].NotAfter).ToString('dd.MM.yyyy'))) - das alte kann entfernt werden." }
        elseif ($days -lt 0) { $amp = 'Rot'; $rec = 'Abgelaufen: erneuern oder entfernen, falls nicht mehr benutzt.' }
        elseif ($days -le [int]$Settings.CertWarnDays) { $amp = 'Rot'; $rec = "Läuft in $days Tagen ab: jetzt erneuern." }
        elseif ($days -le [int]$Settings.CertInfoDays) { $amp = 'Gelb'; $rec = "Läuft in $days Tagen ab: Erneuerung planen." }
        if ($amp -in 'Rot', 'Gelb' -and $c.Template -and $c.HasKey) { $rec += ' Automatische Registrierung prüfen (Vorlage ' + $c.Template + ').' }
        $doc = $script:DUMonDocs.Cert; if ($c.IsCa) { $doc = $script:DUMonDocs.CertCa; if ($amp -in 'Rot', 'Gelb') { $rec = "Zertifikat einer Zertifizierungsstelle! $rec" } }
        $name = ([string]$c.Subject -replace '^CN=', '' -split ',')[0]
        [pscustomobject]@{ Quelle = [string]$c.Quelle; Speicher = [string]$c.Store; Name = $name; Aussteller = (([string]$c.Issuer -replace '^CN=', '') -split ',')[0]; Ablauf = ([datetime]$c.NotAfter).ToString('yyyy-MM-dd'); Tage = $days
                           Ampel = $amp; Empfehlung = $rec; Zweck = [string]$c.Eku; Vorlage = [string]$c.Template; Fingerabdruck = [string]$c.Thumbprint; Doku = $doc }
    }
}
function Get-DUMonitorUrl {
    <# .SYNOPSIS  Zusätzliche HTTPS-Adressen für die Zertifikatsprüfung = Monitoring.Urls aus der Konfiguration. #>
    [CmdletBinding()] param([string]$ConfigPath, [hashtable]$Config)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    @((Get-DUMonitorSettings $cfg).Urls | Where-Object { $_ } | ForEach-Object { ([string]$_).Trim() } | Select-Object -Unique)
}
function Set-DUConfigValue {
    <#
    .SYNOPSIS  Setzt EINEN Wert in der Konfigurationsdatei (psd1), ohne andere Einstellungen oder Kommentare anzufassen:
               ersetzt nur die Zeile 'Schlüssel = …' im Abschnitt bzw. ergänzt Zeile/Abschnitt. Vorher Sicherung Config\Backup\<Zeit>_<Abschnitt>.<Schlüssel>\,
               danach Prüfung, ob die Datei gültig ist (sonst bleibt die alte unverändert).
    .EXAMPLE   Set-DUConfigValue -Section Monitoring -Key Urls -Value @('mail.firma.de') -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][ValidatePattern('^\w+$')][string]$Section, [Parameter(Mandatory)][ValidatePattern('^\w+$')][string]$Key, [AllowEmptyCollection()][AllowNull()][object]$Value, [string]$Comment, [string]$ConfigPath, [hashtable]$Config)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $file = [string]$cfg._ConfigPath; if (-not $file) { $file = $ConfigPath }
    if (-not $file -or -not (Test-Path -LiteralPath $file)) { throw 'Konfigurationsdatei nicht gefunden.' }
    $q = { param($s) "'" + ([string]$s -replace "'", "''") + "'" }
    $lit = if ($null -eq $Value) { '$null' } elseif ($Value -is [bool]) { "`$$($Value.ToString().ToLower())" } elseif ($Value -is [int] -or $Value -is [double]) { [string]$Value }
           elseif ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) { '@(' + ((@($Value) | ForEach-Object { & $q $_ }) -join ', ') + ')' } else { & $q $Value }
    $text = [IO.File]::ReadAllText($file)
    $nl = if ($text -match "`r`n") { "`r`n" } else { "`n" }
    $lines = [System.Collections.Generic.List[string]]::new([string[]]($text -split "`r?`n"))
    $start = -1; for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -match "^\s*$Section\s*=\s*@\{") { $start = $i; break } }
    $cm = if ($Comment) { "   # $Comment" } else { '' }
    if ($start -lt 0) {
        $end = -1; for ($i = $lines.Count - 1; $i -ge 0; $i--) { if ($lines[$i] -match '^\s*\}\s*$') { $end = $i; break } }
        if ($end -lt 0) { throw 'Aufbau der Konfigurationsdatei nicht erkannt (schließende Klammer fehlt).' }
        $lines.InsertRange($end, [string[]]@('', "    $Section = @{", "        $Key = $lit$cm", '    }'))
    } else {
        $depth = 0; $end = -1; $hit = -1
        for ($i = $start; $i -lt $lines.Count; $i++) {
            $l = ($lines[$i] -replace "'[^']*'", "''") -replace '#.*$', ''
            if ($i -gt $start -and $depth -eq 1 -and $lines[$i] -match "^\s*$Key\s*=") { $hit = $i }
            $depth += ([regex]::Matches($l, '\{')).Count - ([regex]::Matches($l, '\}')).Count
            if ($depth -le 0) { $end = $i; break }
        }
        if ($end -lt 0) { throw "Abschnitt $Section nicht vollständig erkannt." }
        if ($hit -ge 0) {
            $old = $lines[$hit]
            if ($old -match "^\s*$Key\s*=\s*@\([^)]*$" ) { throw "Der Wert $Section.$Key steht über mehrere Zeilen - bitte in der Konfiguration selbst ändern." }
            $ind = ([regex]::Match($old, '^\s*')).Value
            # Kommentar der Zeile behalten: erstes '#' außerhalb von '…'
            $inq = $false; $ci = -1; for ($j = 0; $j -lt $old.Length; $j++) { $ch = $old[$j]; if ($ch -eq "'") { $inq = -not $inq } elseif ($ch -eq '#' -and -not $inq) { $ci = $j; break } }
            $oc = if ($ci -ge 0) { '   ' + $old.Substring($ci) } elseif ($cm) { $cm } else { '' }
            $lines[$hit] = "$ind$Key = $lit$oc"
        } else {
            if ($lines[$start] -match '\}\s*$') { throw "Abschnitt $Section steht in einer Zeile - bitte in der Konfiguration selbst ändern." }
            $lines.Insert($start + 1, "        $Key = $lit$cm")
        }
    }
    $newText = ($lines -join $nl)
    $tmp = [IO.Path]::Combine([IO.Path]::GetTempPath(), "du_cfg_$([guid]::NewGuid().ToString('N')).psd1")
    [IO.File]::WriteAllText($tmp, $newText, (New-Object Text.UTF8Encoding($true)))
    try { $chk = Import-PowerShellDataFile -Path $tmp } catch { Remove-Item $tmp -Force -ErrorAction SilentlyContinue -WhatIf:$false; throw "Änderung abgebrochen, die Datei wäre ungültig: $($_.Exception.Message)" }
    Remove-Item $tmp -Force -ErrorAction SilentlyContinue -WhatIf:$false
    if (-not $chk.ContainsKey($Section)) { throw 'Änderung abgebrochen (Abschnitt nach dem Schreiben nicht lesbar).' }
    if (-not $PSCmdlet.ShouldProcess($file, "$Section.$Key = $lit")) { return }
    $bd = Join-Path (Join-Path (Split-Path $file) 'Backup') ("{0}_{1}.{2}" -f (Get-Date -Format 'yyyyMMdd_HHmmss'), $Section, $Key)
    New-Item -ItemType Directory -Path $bd -Force | Out-Null; Copy-Item -LiteralPath $file -Destination $bd -Force
    [IO.File]::WriteAllText($file, $newText, (New-Object Text.UTF8Encoding($true)))
    Write-DULog "Konfiguration: $Section.$Key = $lit (Sicherung $bd)" 'OK'
}
function Set-DUMonitorUrl {
    <# .SYNOPSIS  Monitoring.Urls in der Konfiguration setzen (ersetzt die Liste; nur diese Zeile wird geändert, vorher Sicherung).
       .EXAMPLE   Set-DUMonitorUrl -Url 'mail.firma.de', 'remote.firma.de:4433' #>
    [CmdletBinding(SupportsShouldProcess)] param([AllowEmptyCollection()][string[]]$Url = @(), [string]$ConfigPath, [hashtable]$Config)
    $list = @($Url | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ } | Select-Object -Unique)
    $p = @{ Section = 'Monitoring'; Key = 'Urls'; Value = $list; Comment = 'zusätzliche HTTPS-Adressen für die Zertifikatsprüfung'; WhatIf = [bool]$WhatIfPreference; Confirm = $false }
    if ($Config) { $p.Config = $Config } elseif ($ConfigPath) { $p.ConfigPath = $ConfigPath }
    Set-DUConfigValue @p
}
function ConvertTo-DUHostPort([string]$Url) {
    $u = ([string]$Url).Trim() -replace '^https?://', '' -replace '/.*$', ''
    if ($u -match '^\[(.+)\](?::(\d+))?$') { return @($Matches[1], $(if ($Matches[2]) { [int]$Matches[2] } else { 443 })) }
    $h, $p = $u -split ':', 2
    @($h, $(if ($p -match '^\d+$') { [int]$p } else { 443 }))
}
function Get-DUCertificateHealth {
    <#
    .SYNOPSIS  Ablaufende Zertifikate: Computerzertifikate aller Server aus dem AD (Speicher Eigene, Remotedesktop, Webhosting) per WinRM,
               HTTPS-Weboberflächen aller Geräte aus dem letzten Netzwerkscan (Netzwerk & Domäne) und eigene Adressen (Get-/Set-DUMonitorUrl, Monitoring.Urls).
               Je Quelle eine Übersichtszeile (Speicher 'Übersicht'): was geprüft wurde bzw. warum nicht.
    .PARAMETER ComputerName  Server; ohne Angabe alle aktiven Server aus dem AD.
    .PARAMETER NoWeb         Weboberflächen und Adressen nicht prüfen.
    .EXAMPLE   Get-DUCertificateHealth | Where-Object Ampel -ne 'Grün' | Format-Table Ampel, Quelle, Name, Ablauf, Tage
    #>
    [CmdletBinding()] param([string[]]$ComputerName, [switch]$NoWeb, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential, [object[]]$Certs, [object[]]$WebTargets, [object]$Doc)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath; $set = Get-DUMonitorSettings $cfg
    $sum = New-Object System.Collections.Generic.List[object]
    $S = { param($q, $typ, $amp, $txt) $sum.Add([pscustomobject]@{ Quelle = $q; Speicher = 'Übersicht'; Name = $typ; Aussteller = ''; Ablauf = ''; Tage = $null; Ampel = $amp; Empfehlung = $txt; Zweck = ''; Vorlage = ''; Fingerabdruck = ''; Doku = '' }) }
    $lokal = Test-DULokal
    if (-not $Certs) {
        $Certs = @()
        if ($lokal -and -not $ComputerName) { $ComputerName = @($env:COMPUTERNAME) }   # Lokal-Update-Tool: dieser Computer (Computer- und eigene Zertifikate)
        # 1) Server aus dem AD
        if (-not $ComputerName) {
            try {
                $ctx = Get-DUAdContext
                $ComputerName = @(Search-DUAd -Base $ctx.Dn -Filter '(&(objectCategory=computer)(operatingSystem=*Server*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))' -Props 'dNSHostName', 'name' | ForEach-Object { if ($_.dNSHostName) { [string]$_.dNSHostName } else { [string]$_.name } } | Where-Object { $_ } | Sort-Object -Unique)
            } catch { & $S 'AD' 'Server' 'Gelb' "Server konnten nicht aus dem AD gelesen werden: $($_.Exception.Message)" }
        }
        if (@($ComputerName).Count) {
            Write-DULog "Zertifikate: $(@($ComputerName).Count) $(if ($lokal) { 'Computer (lokal)' } else { 'Server per WinRM' }) …"
            foreach ($r in @(Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:CertStoreBlock -ArgumentList @([bool]$lokal) -Credential $Credential)) {
                $n = ($r.ComputerName -split '\.')[0].ToUpper()
                if (-not $r.Ok) { Write-DULog "$n : Zertifikate | FEHLER: $($r.Error)" 'WARN'; & $S $n 'Server (WinRM)' 'Gelb' "nicht geprüft: $($r.Error)"; continue }
                $cs = @($r.Data | Where-Object { $_ })
                foreach ($c in $cs) { $c | Add-Member -NotePropertyName Quelle -NotePropertyValue $n -Force; $Certs += $c }
                & $S $n 'Server (WinRM)' 'Info' "$($cs.Count) Computerzertifikat(e) gelesen$(if (-not $cs.Count) { ' (keine vorhanden - z. B. kein IIS/RDS/Zertifizierungsstelle)' })"
            }
        } elseif (-not $sum.Count) { & $S 'AD' 'Server' 'Gelb' 'keine aktiven Server im AD gefunden' }
        # 2) HTTPS-Weboberflächen aus dem Netzwerkscan + eigene Adressen
        if (-not $NoWeb) {
            if ($null -eq $WebTargets) {
                $WebTargets = @()
                if (-not $Doc -and -not $lokal) { try { $Doc = Get-DUDomainDoc -Cached -Config $cfg } catch { } }
                if ($lokal) { }
                elseif ($Doc) {
                    foreach ($n in @(@($Doc.Network) | Where-Object { $_ -and $_.WebUrl })) {
                        foreach ($u in @(([string]$n.WebUrl) -split '\s+' | Where-Object { $_ -like 'https://*' })) {
                            $hp = ConvertTo-DUHostPort $u
                            $WebTargets += [pscustomobject]@{ Host = $hp[0]; Port = $hp[1]; Label = "$(if ($n.Name) { ([string]$n.Name -split '\.')[0] } else { $n.IP }) ($($hp[0]):$($hp[1]))"; Kind = 'Weboberfläche' }
                        }
                    }
                    if (-not $WebTargets.Count) { & $S 'Netzwerkscan' 'Weboberflächen' 'Info' "im letzten Netzwerkscan ($($Doc.Collected)) keine Geräte mit HTTPS-Weboberfläche" }
                } else { & $S 'Netzwerkscan' 'Weboberflächen' 'Info' 'noch kein Netzwerkscan vorhanden (Menü Netzwerk: Netzwerk & Domäne erfassen) - Weboberflächen nicht geprüft' }
                $urls = @(Get-DUMonitorUrl -Config $cfg)
                foreach ($u in $urls) { $hp = ConvertTo-DUHostPort $u; $WebTargets += [pscustomobject]@{ Host = $hp[0]; Port = $hp[1]; Label = "$($hp[0]):$($hp[1])"; Kind = 'Adresse' } }
                if (-not $urls.Count) { & $S 'Monitoring.Urls' 'Webadressen' 'Info' 'keine zusätzlichen Adressen in Monitoring.Urls (Knopf "Adressen (Monitoring.Urls) …", z. B. Mailserver, Webseite, VPN)' }
                else { & $S 'Monitoring.Urls' 'Webadressen' 'Info' "aus der Konfiguration: $($urls -join ', ')" }
            }
            $seen = @{}
            foreach ($w in @($WebTargets)) {
                $key = "$($w.Host):$($w.Port)".ToLower(); if ($seen[$key]) { continue }; $seen[$key] = $true
                $x = Invoke-DURawHttp -IP $w.Host -Port ([int]$w.Port) -Tls -TimeoutMs 4000
                if ($x.Cert) {
                    $Certs += [pscustomobject]@{ Quelle = $w.Label; Store = $w.Kind; Subject = $x.Cert.Subject; Issuer = $x.Cert.Issuer; NotAfter = $x.Cert.NotAfter; Thumbprint = $x.Cert.Thumbprint; HasKey = $false; Eku = 'Serverauthentifizierung'; Template = ''; IsCa = $false }
                } else { & $S $w.Label $w.Kind 'Gelb' "Zertifikat nicht lesbar: $($x.Error)" }
            }
            if ($seen.Count) { & $S 'Web' 'Weboberflächen/Adressen' 'Info' "$($seen.Count) HTTPS-Adresse(n) abgefragt" }
        }
    }
    $f = @(Get-DUCertificateFindings -Certs $Certs -Settings $set | Sort-Object @{ e = { @{ Rot = 0; Gelb = 1; Info = 2; 'Grün' = 3 }[$_.Ampel] } }, Tage)
    $ok = @($f | Where-Object Ampel -eq 'Grün').Count
    if ($f.Count) { & $S 'Gesamt' 'Ergebnis' 'Info' "$($f.Count) Zertifikat(e): $(@($f | Where-Object Ampel -eq 'Rot').Count) Rot, $(@($f | Where-Object Ampel -eq 'Gelb').Count) Gelb, $ok gültig (über 'Auch gültige anzeigen' einblenden)" }
    @($f) + $sum.ToArray()
}

# ------------------------------ Arbeitsfreie Tage ------------------------------
$script:DUHolidayCache = @{}
function Get-DUGermanHoliday {
    <#
    .SYNOPSIS  Gesetzliche Feiertage eines Jahres in Deutschland. -Region = Kürzel des Bundeslands (BW BY BE BB HB HH HE MV NI NW RP SL SN ST SH TH), 'DE' oder leer = nur die bundesweiten.
    #>
    param([Parameter(Mandatory)][int]$Year, [string]$Region = '')
    $a = $Year % 19; $b = [math]::Floor($Year / 100); $c = $Year % 100   # Ostersonntag nach Gauß/Meeus (gregorianisch)
    $h = (19 * $a + $b - [math]::Floor($b / 4) - [math]::Floor(($b - [math]::Floor(($b + 8) / 25) + 1) / 3) + 15) % 30
    $l = (32 + 2 * ($b % 4) + 2 * [math]::Floor($c / 4) - $h - ($c % 4)) % 7
    $m = $h + $l - 7 * [math]::Floor(($a + 11 * $h + 22 * $l) / 451) + 114
    $easter = New-Object datetime $Year, ([int][math]::Floor($m / 31)), ([int]($m % 31) + 1)
    $d = { param($mo, $da) New-Object datetime $Year, $mo, $da }
    $o = [System.Collections.Generic.List[datetime]]::new()
    foreach ($x in (& $d 1 1), $easter.AddDays(-2), $easter.AddDays(1), (& $d 5 1), $easter.AddDays(39), $easter.AddDays(50), (& $d 10 3), (& $d 12 25), (& $d 12 26)) { $o.Add($x) }
    $rg = ([string]$Region).Trim().ToUpper()
    if ($rg -in 'BW', 'BY', 'ST') { $o.Add((& $d 1 6)) }                                              # Heilige Drei Könige
    if ($rg -in 'BE', 'MV') { $o.Add((& $d 3 8)) }                                                    # Frauentag
    if ($rg -in 'BW', 'BY', 'HE', 'NW', 'RP', 'SL') { $o.Add($easter.AddDays(60)) }                   # Fronleichnam
    if ($rg -in 'BY', 'SL') { $o.Add((& $d 8 15)) }                                                   # Mariä Himmelfahrt (Bayern: überwiegend katholische Gemeinden)
    if ($rg -eq 'TH') { $o.Add((& $d 9 20)) }                                                         # Weltkindertag
    if ($rg -in 'BB', 'HB', 'HH', 'MV', 'NI', 'SH', 'SN', 'ST', 'TH') { $o.Add((& $d 10 31)) }        # Reformationstag
    if ($rg -in 'BW', 'BY', 'NW', 'RP', 'SL') { $o.Add((& $d 11 1)) }                                 # Allerheiligen
    if ($rg -eq 'SN') { $x = & $d 11 22; while ($x.DayOfWeek -ne 'Wednesday') { $x = $x.AddDays(-1) }; $o.Add($x) }   # Buß- und Bettag
    $o.ToArray()
}
function Test-DUFreeDay([datetime]$Date, [hashtable]$Settings) {
    # Samstag, Sonntag, gesetzlicher Feiertag oder eigener freier Tag (Monitoring.FreeDays: 'TT.MM.' jedes Jahr, 'TT.MM.JJJJ' einmalig)
    if ($Date.DayOfWeek -in 'Saturday', 'Sunday') { return $true }
    $k = "$($Date.Year)|$($Settings.HolidayRegion)"
    if (-not $script:DUHolidayCache.ContainsKey($k)) { $script:DUHolidayCache[$k] = @(Get-DUGermanHoliday -Year $Date.Year -Region $Settings.HolidayRegion | ForEach-Object { $_.ToString('yyyyMMdd') }) }
    if ($script:DUHolidayCache[$k] -contains $Date.ToString('yyyyMMdd')) { return $true }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    foreach ($f in @($Settings.FreeDays)) { if ($f -and ([string]$f).Trim() -in $Date.ToString('dd.MM.', $inv), $Date.ToString('dd.MM.yyyy', $inv)) { return $true } }
    $false
}
function Get-DUBackupAge {
    <# Alter einer Sicherung in Stunden, Wochenenden und Feiertage nicht mitgezählt (Monitoring.BackupSkipFreeDays). Note erklärt es, wenn die Sicherung sonst zu alt wäre. Ohne Zeitpunkt 99999. #>
    param([object]$Time, [hashtable]$Settings, [datetime]$Now, [double]$Max)
    $t0 = $null; try { if ($Time) { $t0 = [datetime]$Time } } catch { }
    if (-not $t0) { return [pscustomobject]@{ Hours = 99999; Note = '' } }
    $raw = ($Now - $t0).TotalHours; $h = $raw
    if ($Settings.BackupSkipFreeDays -and $raw -gt 0 -and $raw -lt 24 * 366) {
        for ($d = $t0.Date; $d -le $Now.Date; $d = $d.AddDays(1)) {
            if (-not (Test-DUFreeDay $d $Settings)) { continue }
            $from = if ($d -gt $t0) { $d } else { $t0 }; $to = if ($d.AddDays(1) -lt $Now) { $d.AddDays(1) } else { $Now }
            $h -= ($to - $from).TotalHours
        }
    }
    [pscustomobject]@{ Hours = [int]$h; Note = $(if ([int]$raw -gt $Max -and [int]$h -le $Max) { ' (Wochenende und Feiertage nicht mitgezählt)' } else { '' }) }
}

# ------------------------------ Datensicherung ------------------------------
$script:BackupBlock = {
    $o = [ordered]@{ Name = $env:COMPUTERNAME; Wsb = $null; Veeam = @(); VeeamSvc = @(); Shadows = @(); Other = @(); Wbadmin = ''; FileHistory = @(); ClientBackup = $null; OneDrive = @(); Aip = $null; Vm = $null; AdCopy = $null }
    # Virtuelle Maschine (ab v5.9.2): Hyper-V trägt den Namen des Hosts in die Registry der VM ein (Datenaustausch), VMware u. a. nicht
    try {
        $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop; $mm = "$($cs.Manufacturer) $($cs.Model)"
        $hv = if ($mm -match '(?i)Microsoft.*Virtual Machine') { 'Hyper-V' } elseif ($mm -match '(?i)VMware') { 'VMware' } elseif ($mm -match '(?i)QEMU|KVM|Xen|VirtualBox|Nutanix|Virtual Machine') { 'Virtualisierung' } else { '' }
        if ($hv) {
            $gp = $null; if ($hv -eq 'Hyper-V') { $gp = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters' -ErrorAction SilentlyContinue }
            $hn = ''; $vn = ''; if ($gp) { $hn = [string]$gp.PhysicalHostNameFullyQualified; if (-not $hn) { $hn = [string]$gp.PhysicalHostName }; $vn = [string]$gp.VirtualMachineName }
            $rep = ''; if ($hv -eq 'Hyper-V') { try { $rep = [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\External' -ErrorAction Stop).WinDomainToolkitBackup } catch { } }   # Meldung des Hosts (Host-Sicherung.cmd)
            $o.Vm = [pscustomobject]@{ Type = $hv; HostName = $hn; VmName = $vn; Report = $rep }
        }
    } catch { }
    try {
        if (Get-Command Get-WBSummary -ErrorAction SilentlyContinue) {
            $s = Get-WBSummary -ErrorAction Stop
            $o.Wsb = [pscustomobject]@{ LastSuccess = $s.LastSuccessfulBackupTime; LastResult = [string]$s.LastBackupResultHR; LastTime = $s.LastBackupTime; Next = $s.NextBackupTime; Versions = [int]$s.NumberOfVersions; Detailed = [string]$s.DetailedMessage }
        }
    } catch { $o.Wbadmin = $_.Exception.Message }
    # Eigene AD-Kopie auf Domänencontrollern (ab v5.10, AdSicherung.ps1)
    try {
        $ad = Join-Path $env:ProgramData 'WinDomainToolkit-ADSicherung'
        if (Test-Path -LiteralPath (Join-Path $ad 'einstellungen.json')) {
            $st = $null; $sf = Join-Path $ad 'stand.json'; if (Test-Path -LiteralPath $sf) { $st = [IO.File]::ReadAllText($sf) | ConvertFrom-Json }
            $cf = [IO.File]::ReadAllText((Join-Path $ad 'einstellungen.json')) | ConvertFrom-Json
            $utc = { param($x) if ($x -is [datetime]) { $x.ToLocalTime() } elseif ($x) { [datetime]::Parse([string]$x, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime() } }
            $dir = if ($st) { [string]$st.Ordner } else { '' }
            $o.AdCopy = [pscustomobject]@{ Target = [string]$cf.Ziel; Days = [int]$cf.Tage; Since = (& $utc $cf.Seit); Last = $(if ($st) { & $utc $st.Erfolg }); Tried = $(if ($st) { & $utc $st.Versuch }); Ok = [bool]($st -and $st.Ok)
                                           Text = $(if ($st) { [string]$st.Text } else { '' }); Folder = $dir; Missing = [bool]($dir -and -not $dir.StartsWith('\\') -and -not (Test-Path -LiteralPath $dir)) }
        }
    } catch { }
    foreach ($ln in @('Veeam Agent', 'Veeam Backup')) {
        try {
            foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = $ln; Id = 190 } -MaxEvents 10 -ErrorAction Stop)) {
                $m = [string]$e.Message; $res = 'unbekannt'
                if ($m -match '(?i)\bfailed\b|fehlgeschlagen') { $res = 'Failed' } elseif ($m -match '(?i)\bwarning\b|warnung') { $res = 'Warning' } elseif ($m -match '(?i)\bsuccess') { $res = 'Success' }
                $o.Veeam += [pscustomobject]@{ Log = $ln; Time = $e.TimeCreated; Result = $res; Text = ($m -replace '\s+', ' ').Substring(0, [math]::Min(200, ($m -replace '\s+', ' ').Length)) }
            }
        } catch { }
    }
    # Arbeitsstationen (ab v5.2): Dateiversionsverlauf je Benutzerprofil, "Sichern und Wiederherstellen (Windows 7)" und OneDrive-Ordnersicherung
    if ([int](Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).ProductType -eq 1) {
        foreach ($u in @(Get-ChildItem -Path (Join-Path $env:SystemDrive 'Users') -Directory -Force -ErrorAction SilentlyContinue)) {
            $cd = Join-Path $u.FullName 'AppData\Local\Microsoft\Windows\FileHistory\Configuration'
            if (-not (Test-Path -LiteralPath $cd)) { continue }
            $cf = Get-ChildItem -LiteralPath $cd -Filter 'Config*.xml' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            $cat = Get-ChildItem -LiteralPath $cd -Filter 'Catalog*.edb' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            $tgt = ''; $en = $null
            if ($cf) { try { $x = [IO.File]::ReadAllText($cf.FullName); if ($x -match '<TargetUrl>([^<]*)</TargetUrl>') { $tgt = $Matches[1] }; if ($x -match '<Enabled>(\d)</Enabled>') { $en = ($Matches[1] -eq '1') } } catch { } }
            if ($cf) { $o.FileHistory += [pscustomobject]@{ User = $u.Name; Target = $tgt; Enabled = $en; Last = $(if ($cat) { $cat.LastWriteTime } else { $null }) } }
        }
        try {
            $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Backup'; Id = 4, 5, 8, 9, 17, 22, 49, 50, 517, 521, 527, 528, 544, 545, 546, 561, 564, 612 } -MaxEvents 20 -ErrorAction Stop)
            $ok = @($ev | Where-Object Id -eq 4 | Sort-Object TimeCreated -Descending)[0]
            $o.ClientBackup = [pscustomobject]@{ LastSuccess = $(if ($ok) { $ok.TimeCreated } else { $null }); LastTime = $ev[0].TimeCreated; LastOk = ($ev[0].Id -eq 4) }
        } catch { }
        foreach ($k in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
            foreach ($a in @(Get-ChildItem (Join-Path $k.PSPath 'Software\Microsoft\OneDrive\Accounts') -ErrorAction SilentlyContinue)) {
                $kfm = $null; try { $kfm = (Get-ItemProperty -LiteralPath $a.PSPath -ErrorAction Stop).KfmFoldersProtectedNow } catch { }
                $mail = ''; try { $mail = [string](Get-ItemProperty -LiteralPath $a.PSPath -ErrorAction Stop).UserEmail } catch { }
                if ($null -ne $kfm -and [int]$kfm -gt 0) { $o.OneDrive += "$($a.PSChildName)$(if ($mail) { " ($mail)" })" }
            }
        }
    }
    # Actiphy ActiveImage Protector (ab v5.5, Markus: AIP22VE-MSP): Produkt, Dienst, Aufgabenergebnisse aus dem Ereignisprotokoll
    try {
        $prod = @(foreach ($rk in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') {
            Get-ItemProperty -Path $rk -ErrorAction SilentlyContinue | Where-Object { [string]$_.DisplayName -match '(?i)ActiveImage Protector' } })
        $svc = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)^Aip' -or $_.DisplayName -match '(?i)ActiveImage' })
        if ($prod -or $svc) {
            $aip = [ordered]@{ Product = $(if ($prod) { "$($prod[0].DisplayName) $($prod[0].DisplayVersion)".Trim() } else { '' }); Services = @($svc | ForEach-Object { "$($_.DisplayName) ($($_.Status))" }); Running = [bool]@($svc | Where-Object { [string]$_.Status -eq 'Running' }); Events = @(); Log = @(); LogFile = @(); Runs = @() }
            # Quellen ermitteln statt raten: Anbieter im Anwendungsprotokoll und eigene Protokolle mit ActiveImage/Actiphy/Aip im Namen
            $prov = @(); try { $prov = @((Get-WinEvent -ListLog Application -ErrorAction Stop).ProviderNames | Where-Object { $_ -match '(?i)ActiveImage|Actiphy|^Aip' }) } catch { }
            $logs = @(Get-WinEvent -ListLog * -ErrorAction SilentlyContinue | Where-Object { $_.LogName -match '(?i)ActiveImage|Actiphy' -and $_.RecordCount } | ForEach-Object { $_.LogName })
            $ev = @()
            if ($prov) { try { $ev += @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = $prov; StartTime = (Get-Date).AddDays(-31) } -MaxEvents 200 -ErrorAction Stop) } catch { } }
            foreach ($l in $logs) { try { $ev += @(Get-WinEvent -FilterHashtable @{ LogName = $l; StartTime = (Get-Date).AddDays(-31) } -MaxEvents 200 -ErrorAction Stop) } catch { } }
            foreach ($e in @($ev | Sort-Object TimeCreated -Descending)) {
                $m = (([string]$e.Message -replace '\s+', ' ') -replace '\b0 \([^)]*(erfolgreich|successful)[^)]*\)', '').Trim(); $res = ''
                if ($m -match '(?i)activation|licen[sc]e|aktivierung|lizenz') { $aip.Log += "$($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) $($m.Substring(0, [math]::Min(300, $m.Length)))"; continue }
                # Laut Actiphy, Quelle "Aip": 1101 = erfolgreich, 1201 = abgebrochen, 1301 = fehlgeschlagen. Ohne besondere Einstellung schreibt AIP nur 1201 und 1301.
                if ($e.ProviderName -match '(?i)^Aip' -and [int]$e.Id -in 1101, 1201, 1301) { $res = $(if ([int]$e.Id -eq 1101) { 'Success' } else { 'Failed' }) }
                elseif ($m -match '(?i)creating image using|started task|task \d+ queued|running schedule|stop message|service (\[[^\]]*\] )?(started|stopped)') { continue }   # Beginn, kein Ergebnis
                elseif ($m -match '(?i)exit code (-?\d+)') { $res = switch ($Matches[1]) { '0' { 'Success' } '-2' { 'Warning' } default { 'Failed' } } }
                elseif ([int]$e.Level -in 1, 2 -or $m -match '(?i)\bfailed\b|\bfailure\b|fehlgeschlagen|\bcancel|abgebrochen') { $res = 'Failed' }
                elseif ([int]$e.Level -eq 3 -or $m -match '(?i)\bwarning\b|warnung') { $res = 'Warning' }
                elseif ($m -match '(?i)succe|complet|erfolgreich|abgeschlossen|finished') { $res = 'Success' }
                if ($m -match '(?i)überprüfung|verif') { continue }   # Überprüfung eines Images ist keine Sicherung
                if (-not $res -or ([int]$e.Id -notin 1101, 1201, 1301 -and $m -notmatch '(?i)backup|sicherung|task|aufgabe|image')) { continue }   # nur Aufgaben-/Sicherungsereignisse
                $jn = if ($m -match '(?i)\b(?:mit Aufgabe|Aufgabe|task) (.+?)(?:INC|FULL|DIFF)? (?:war|ist|wurde|has|was|is|failed|fehlgeschlagen|erfolgreich)\b') { $Matches[1] } else { '' }   # "... mit Aufgabe HOST_VM_VM BackupINC war erfolgreich"
                $aip.Events += [pscustomobject]@{ Time = $e.TimeCreated; Result = $res; Id = [int]$e.Id; Job = $jn; Text = $m.Substring(0, [math]::Min(600, $m.Length)) }   # Text nennt ggf. die gesicherte VM
                if ($aip.Events.Count -ge 200) { break }
            }
            # Eigenes Protokoll von AIP (ab v5.12.1): nennt Auftrag, Beginn und Ende. Ausgewertet wird es in Get-DUAipEvent.
            $dirs = @(foreach ($x in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)^Aip' -or $_.DisplayName -match '(?i)ActiveImage' })) { if ([string]$x.PathName -match '^\s*"?(.+?\.exe)') { Split-Path -Parent $Matches[1] } }
                foreach ($x in $prod) { [string]$x.InstallLocation }
                "$env:ProgramFiles\Actiphy\ActiveImage Protector"; "$env:ProgramData\Actiphy")
            $dirs = @($dirs | Where-Object { $_ -match '(?i)Actiphy|ActiveImage' -and (Test-Path -LiteralPath $_) } | ForEach-Object { ([string]$_).TrimEnd('\') } | Sort-Object -Unique)
            $read = {
                param($Path, $Max)
                $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')   # AIP schreibt währenddessen weiter
                try {
                    $b0 = New-Object byte[] 4; $n0 = $fs.Read($b0, 0, 4)
                    $enc = if ($n0 -ge 2 -and (($b0[0] -eq 255 -and $b0[1] -eq 254) -or ($b0[0] -ne 0 -and $b0[1] -eq 0))) { [Text.Encoding]::Unicode } else { [Text.Encoding]::UTF8 }
                    $fs.Position = 2 * [math]::Max(0, [math]::Floor(($fs.Length - $Max) / 2))   # nur das Ende großer Dateien, gerade Position wegen UTF-16
                    (New-Object IO.StreamReader($fs, $enc)).ReadToEnd()
                } finally { $fs.Dispose() }
            }
            # Je Lauf eine Datei: Logs\<Art>\<Auftrag>\<Beginn in Unix-Sekunden>.log. Am Ende steht "{IDS_STRING3018}Exit Code: n", solange der Lauf dauert fehlt die Zeile.
            $epoch = New-Object datetime 1970, 1, 1, 0, 0, 0, ([DateTimeKind]::Utc); $from = (Get-Date).ToUniversalTime().AddDays(-31)
            foreach ($kind in @($dirs | ForEach-Object { Get-ChildItem -LiteralPath (Join-Path $_ 'Logs') -Directory -ErrorAction SilentlyContinue })) {
                foreach ($jd in @(Get-ChildItem -LiteralPath $kind.FullName -Directory -ErrorAction SilentlyContinue)) {
                    $rf = @(Get-ChildItem -LiteralPath $jd.FullName -Filter '*.log' -File -ErrorAction SilentlyContinue | Where-Object { $_.BaseName -match '^\d{9,10}$' -and $epoch.AddSeconds([double]$_.BaseName) -gt $from } | Sort-Object { [double]$_.BaseName } -Descending)
                    $okSeen = $false; $k = 0
                    foreach ($f in $rf) {
                        $code = $null; try { $c = [regex]::Matches((& $read $f.FullName 256KB), '(?im)(?:\{IDS_STRING3018\}[^:\r\n]*|^\S+ \S+ +Exit Code):\s*(-?\d+)'); if ($c.Count) { $code = [int]$c[$c.Count - 1].Groups[1].Value } } catch { continue }
                        $aip.Runs += [pscustomobject]@{ Kind = $kind.Name; Job = $jd.Name; Start = $epoch.AddSeconds([double]$f.BaseName).ToLocalTime(); End = $f.LastWriteTime; Code = $code }
                        if ($code -in 0, -2) { $okSeen = $true }
                        $k++; if (($okSeen -and $k -ge 3) -or $k -ge 40) { break }   # bis zum letzten Erfolg zurück
                    }
                }
            }
            if ($aip.Runs.Count) { $aip.LogFile += @($dirs | ForEach-Object { Join-Path $_ 'Logs' } | Where-Object { Test-Path -LiteralPath $_ }) }
            $files = @($dirs | ForEach-Object { Join-Path $_ 'aip.log' } | Where-Object { Test-Path -LiteralPath $_ } | Get-Item)
            foreach ($f in $files) {
                try {
                    $all = @((& $read $f.FullName 3MB) -split '\r?\n' | Where-Object { $_ -match '^\W{0,3}\d{1,4}[./-]\d{1,2}[./-]\d{1,4}[ T]+\d{1,2}:\d{2}' })
                    $l = @($all | Where-Object { $_ -match '(?i)Running Schedule|Started task|Task \d+ (queued|completed)|Creating image using|Protector Service|License will|activation error' } | Select-Object -Last 1500)
                    # aip.log schreibt "MM/dd/yyyy HH:mm:ss.fff" in UTC: in Ortszeit umsetzen. Ob UTC, zeigt der Vergleich der letzten Zeile mit der Dateizeit.
                    $rx = '^\W{0,3}(\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2})\S*'; $ci = [Globalization.CultureInfo]::InvariantCulture
                    if ($all.Count -and $all[-1] -match $rx) {
                        $z = [datetime]::ParseExact($Matches[1], 'MM/dd/yyyy HH:mm:ss', $ci)
                        $utc = [math]::Abs(($z - $f.LastWriteTimeUtc).TotalMinutes) -le [math]::Abs(($z - $f.LastWriteTime).TotalMinutes)
                        $l = @(foreach ($x in $l) { if ($x -match $rx) { $z = [datetime]::ParseExact($Matches[1], 'MM/dd/yyyy HH:mm:ss', $ci); if ($utc) { $z = [datetime]::SpecifyKind($z, 'Utc').ToLocalTime() }; $z.ToString('yyyy-MM-dd HH:mm:ss', $ci) + $x.Substring($Matches[0].Length) } else { $x } })
                    }
                    if (-not $l.Count) { continue }
                    $aip.LogFile += $f.FullName
                    $aip.Log += @($l | ForEach-Object { $_.Substring(0, [math]::Min(400, $_.Length)) })
                } catch { }
            }
            $o.Aip = [pscustomobject]$aip
        }
    } catch { }
    foreach ($sv in @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)^Veeam' })) { $o.VeeamSvc += "$($sv.DisplayName) ($($sv.Status))" }
    foreach ($sv in @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)^(obengine|AcronisAgent|AcrSch2Svc|MMS|BackupExec|Arcserve|CASAD2DWebSvc|UrBackup|Altaro|NovaBackup|cbbackup)' })) { $o.Other += "$($sv.DisplayName) ($($sv.Status))" }
    try {
        $vols = @{}; foreach ($v in @(Get-CimInstance Win32_Volume -ErrorAction Stop | Where-Object { $_.DriveLetter })) { $vols[[string]$v.DeviceID] = [string]$v.DriveLetter }
        foreach ($g in @(Get-CimInstance Win32_ShadowCopy -ErrorAction Stop | Group-Object VolumeName)) {
            $last = @($g.Group | Sort-Object InstallDate -Descending)[0]
            $o.Shadows += [pscustomobject]@{ Volume = $(if ($vols[[string]$g.Name]) { $vols[[string]$g.Name] } else { [string]$g.Name }); Count = $g.Count; Last = $last.InstallDate }
        }
    } catch { }
    [pscustomobject]$o
}
function ConvertFrom-DUAipLog {
    <# Protokollzeilen von ActiveImage Protector auswerten (testbar): je Lauf ein Eintrag mit Auftrag und Ergebnis.
       "Creating image using" und "Started task" sind nur der Beginn; "0 (Vorgang erfolgreich)" steht in jeder Zeile und sagt nichts aus.
       Ergebnis erst durch "Task n completed with exit code x". Running/Queued = Lauf ohne Ende. #>
    param([string[]]$Line)
    $ci = [Globalization.CultureInfo]::InvariantCulture; $k = 0
    $rows = @(foreach ($l in @($Line)) {
        if ([string]$l -notmatch '^\W{0,3}(\d{1,4})([./-])(\d{1,2})[./-](\d{1,4})[ T]+(\d{1,2}):(\d{2})(?::(\d{2}))?\S*\s*(.*)$') { continue }
        $g = $Matches; $a = [int]$g[1]; $b = [int]$g[3]; $c = [int]$g[4]
        $y, $mo, $d = $(if ($a -gt 31) { $a, $b, $c } elseif ($g[2] -eq '/' -and $a -le 12) { $c, $a, $b } else { $c, $b, $a })
        try { $t = New-Object datetime $y, $mo, $d, ([int]$g[5]), ([int]$g[6]), ([int]$g[7]) } catch { continue }
        $k++; [pscustomobject]@{ T = $t; K = $k; X = [string]$g[8] }
    })
    # Neueste zuerst gespeichert? Dann umdrehen, sonst stünde bei gleicher Sekunde der Beginn hinter dem Ende.
    if ($rows.Count -gt 1 -and $rows[0].T -gt $rows[-1].T) { foreach ($r in $rows) { $r.K = -$r.K } }
    $runs = New-Object System.Collections.Generic.List[object]; $plan = $null
    foreach ($r in @($rows | Sort-Object T, K)) {
        $x = $r.X
        if ($x -match '(?i)\[(\d+)\] Running Schedule: (.+?)\s*$') { $plan = @{ Id = $Matches[1]; Name = $Matches[2] }; continue }
        if ($x -match '(?i)Task (\d+) queued') { $runs.Add([pscustomobject]@{ Time = $r.T; Result = 'Queued'; Id = 0; Text = ''; Job = [string]$plan.Name; Task = $Matches[1]; Plan = [string]$plan.Id; Start = $r.T }); $plan = $null; continue }
        if ($x -match '(?i)Started task (\d+)') {
            $n = $Matches[1]; $o = @($runs | Where-Object { $_.Task -eq $n -and $_.Result -eq 'Queued' })[-1]
            if ($o) { $o.Result = 'Running'; $o.Time = $r.T; $o.Start = $r.T } else { $runs.Add([pscustomobject]@{ Time = $r.T; Result = 'Running'; Id = 0; Text = ''; Job = [string]$plan.Name; Task = $n; Plan = [string]$plan.Id; Start = $r.T }); $plan = $null }
            continue
        }
        if ($x -match '(?i)Creating image using: (.+?)\s*$') {
            $n = $Matches[1]; $o = @($runs | Where-Object { $_.Result -eq 'Running' -and -not $_.Job })[-1]; if ($o) { $o.Job = $n }   # von Hand gestartet: Name steht erst hier
            continue
        }
        if ($x -match '(?i)Task (\d+) completed with exit code (-?\d+)') {
            $n = $Matches[1]; $code = $Matches[2]; $o = @($runs | Where-Object { $_.Task -eq $n -and ($_.Result -in 'Running', 'Queued' -or $_.Text -eq 'unterbrochen') })[-1]
            if (-not $o) { continue }   # doppelte Zeile, oder Beginn nicht im Ausschnitt: Auftrag unbekannt
            $o.Time = $r.T; $o.Result = $(switch ($code) { '0' { 'Success' } '-2' { 'Warning' } default { 'Failed' } }); $o.Text = "Task $n, exit code $code"; continue
        }
        if ($x -match '(?i)Protector Service.*\b(started|stopped)\b') {
            # Dienst beendet oder neu gestartet: Was da noch lief, ist ohne Ergebnis abgebrochen
            foreach ($o in @($runs | Where-Object { $_.Result -eq 'Running' })) { $o.Result = 'Failed'; $o.Time = $r.T; $o.Text = 'unterbrochen' }
            foreach ($o in @($runs | Where-Object { $_.Result -eq 'Queued' })) { [void]$runs.Remove($o) }
            $plan = $null
        }
    }
    foreach ($o in $runs) { $o.Text = "$($o.Job) $($o.Text)".Trim() }
    $runs
}
function Get-DUAipLicense {
    <# Hinweise auf Lizenz und Aktivierung aus dem AIP-Protokoll: Ablaufdatum, Zeitpunkt eines Aktivierungsfehlers der letzten 48 Stunden. #>
    param([object]$Aip, [datetime]$Now)
    if ($Aip.PSObject.Properties['License'] -and $Aip.License) { return $Aip.License }   # Meldung eines Hosts
    if (-not $Aip.PSObject.Properties['Log']) { return }
    $end = $null; $said = $null; $err = $null
    foreach ($l in @($Aip.Log)) {
        if ([string]$l -notmatch '(?i)License will expired? in (\d+) day|activation error') { continue }
        $days = $Matches[1]; $t = $null
        if ([string]$l -match '^\W{0,3}(\d{1,4})([./-])(\d{1,2})[./-](\d{1,4})[ T]+(\d{1,2}):(\d{2})') {
            $a = [int]$Matches[1]; $b = [int]$Matches[3]; $c = [int]$Matches[4]
            $y, $mo, $d = $(if ($a -gt 31) { $a, $b, $c } elseif ($Matches[2] -eq '/' -and $a -le 12) { $c, $a, $b } else { $c, $b, $a })
            try { $t = New-Object datetime $y, $mo, $d, ([int]$Matches[5]), ([int]$Matches[6]), 0 } catch { continue }
        }
        if (-not $t) { continue }
        if ($null -ne $days) { if (-not $said -or $t -gt $said) { $said = $t; $end = $t.Date.AddDays([int]$days) } } elseif (-not $err -or $t -gt $err) { $err = $t }
    }
    if ($err -and ($Now - $err).TotalHours -gt 48) { $err = $null }
    if ($end -or $err) { [pscustomobject]@{ End = $end; Error = $err } }
}
function Get-DUAipEvent([object]$Aip) {
    # Sicherungsläufe (ohne Überprüfungen). Reihenfolge der Quellen: Protokolldatei je Lauf, sonst aip.log, sonst Windows-Ereignisprotokoll.
    if (-not $Aip) { return }
    $l = @(if ($Aip.PSObject.Properties['Log'] -and @($Aip.Log).Count) { ConvertFrom-DUAipLog @($Aip.Log) }) | Where-Object { $_ -and $_.Job -and $_.Job -notmatch '(?i)_Verify$' }
    $l = @($l)
    $runs = @(if ($Aip.PSObject.Properties['Runs']) { $Aip.Runs | Where-Object { $_ } })
    if (@($runs | Where-Object { $_.Kind -match '(?i)backup' }).Count) {
        $boot = @(@($Aip.Log) | Where-Object { $_ -match '(?i)Protector Service.*\bstarted\b' -and $_ -match '^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)' } | ForEach-Object { [datetime]::ParseExact($_.Substring(0, 19), 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) } | Sort-Object -Descending)[0]
        foreach ($g in @($runs | Where-Object { $_.Kind -match '(?i)backup' } | Group-Object Job)) {
            $x = @($g.Group | Sort-Object Start -Descending)
            $vf = @($runs | Where-Object { $_.Kind -match '(?i)verify' -and $_.Job -eq "$($g.Name)_Verify" -and $null -ne $_.Code } | Sort-Object Start -Descending)[0]
            for ($i = 0; $i -lt $x.Count; $i++) {
                $r = $x[$i]; $res = ''; $t = "$($r.Job) exit code $($r.Code)"; $at = $r.End
                if ($null -eq $r.Code) {
                    # Ohne Ende: läuft noch, außer der Dienst startete danach neu oder derselbe Auftrag lief später erneut
                    if ($i -eq 0 -and -not ($boot -and $boot -gt [datetime]$r.Start)) { $res = 'Running'; $at = $r.Start } else { $res = 'Failed'; $t = "$($r.Job) unterbrochen" }
                } else { $res = $(switch ([int]$r.Code) { 0 { 'Success' } -2 { 'Warning' } default { 'Failed' } }) }
                if ($i -eq 0 -and $res -eq 'Success' -and $vf -and [int]$vf.Code -ne 0 -and [datetime]$vf.Start -ge [datetime]$r.Start) { $res = 'Warning'; $t = "$($r.Job) Überprüfung fehlgeschlagen" }
                [pscustomobject]@{ Time = $at; Result = $res; Id = 0; Text = $t; Job = [string]$r.Job; Task = ''; Start = $r.Start }
            }
            # wartet schon auf den nächsten Lauf (steht nur in aip.log)
            @($l | Where-Object { $_.Result -eq 'Queued' -and $_.Job -eq $g.Name -and [datetime]$_.Time -gt [datetime]$x[0].Start })[-1] | Where-Object { $_ }
        }
        return
    }
    if (@($l | Where-Object { $_.Result -notin 'Running', 'Queued' }).Count) { return $l }
    @($Aip.Events | Where-Object { $_ }) + $l
}
function Get-DUAipVerdict {
    <# Bewertet Sicherungsläufe einer Maschine oder VM (testbar). Ein laufender oder wartender Auftrag ist weder Fehler noch Erfolg. #>
    param([object[]]$Run, [hashtable]$Settings, [datetime]$Now, [int]$Max)
    $all = @($Run | Where-Object { $_ } | Sort-Object Time -Descending)
    $done = @($all | Where-Object { $_.Result -notin 'Running', 'Queued' })
    $last = $done[0]; $ok = @($done | Where-Object { $_.Result -in 'Success', 'Warning' })[0]
    $open = @($all | Where-Object { $_.Result -in 'Running', 'Queued' -and ($Now - [datetime]$_.Time).TotalHours -le 24 -and (-not $last -or [datetime]$_.Time -gt [datetime]$last.Time -or [string]$_.PSObject.Properties['Job'].Value) })[0]
    # Fehlgeschlagen ist auch ein einzelner Auftrag, dem kein eigener Erfolg folgte, selbst wenn danach ein anderer erfolgreich war
    $bad = $null
    foreach ($g in @($done | Group-Object { if ($_.PSObject.Properties['Job']) { [string]$_.Job } else { '' } })) {
        $x = @($g.Group | Sort-Object Time -Descending)[0]
        if ($x.Result -eq 'Failed' -and ($x -eq $last -or ($g.Name -and (Get-DUBackupAge $x.Time $Settings $Now $Max).Hours -le $Max)) -and (-not $bad -or [datetime]$x.Time -gt [datetime]$bad.Time)) { $bad = $x }
    }
    $age = Get-DUBackupAge $ok.Time $Settings $Now $Max
    $job = { param($e) if ($e -and $e.PSObject.Properties['Job'] -and $e.Job) { " ($($e.Job))" } else { '' } }
    $de = @{ Success = 'erfolgreich'; Warning = 'mit Warnung'; Failed = 'fehlgeschlagen' }
    $f = { param($t) ([datetime]$t).ToString('dd.MM.yyyy HH:mm') }
    $txt = @(
        if ($last) { "letztes Ergebnis $(& $f $last.Time): $(if ([string]$last.Text -like '*unterbrochen') { 'durch Dienst- oder Serverneustart unterbrochen' } else { $de[[string]$last.Result] })$(& $job $last)" }
        if ($bad -and $bad -ne $last) { "fehlgeschlagen $(& $f $bad.Time)$(& $job $bad)" }
        if ($ok -and $ok -ne $last) { "letzte erfolgreiche $(& $f $ok.Time)$($age.Note)" } elseif ($ok) { $age.Note.Trim() } elseif ($last) { 'keine erfolgreiche im Protokoll' }
        if ($open) { "$(if ($open.Result -eq 'Queued') { 'wartet auf den Start' } else { 'läuft' }) seit $(& $f $open.Time)$(& $job $open)" }
        elseif (-not $last -and $all.Count) { "gestartet $(& $f $all[0].Time)$(& $job $all[0]), seitdem kein Ergebnis im Protokoll" }
    ) | Where-Object { $_ }
    $amp = 'Grün'; $why = ''
    if ($bad -or $age.Hours -gt $Max) { $amp = 'Rot'; $why = 'alt' }
    elseif ($last.Result -eq 'Warning') { $amp = 'Gelb'; $why = 'warnung' }
    if ($amp -eq 'Rot') {
        if ($open -and (-not $bad -or -not $open.PSObject.Properties['Job'] -or -not $bad.PSObject.Properties['Job'] -or $open.Job -eq $bad.Job)) { $amp = 'Gelb'; $why = 'laeuft' }
        # Nur alte Fehler und nie ein Erfolg im Ereignisprotokoll: AIP protokolliert dort ohne Einstellung nur Fehler
        elseif ($last -and -not $ok -and -not $last.PSObject.Properties['Task'] -and (Get-DUBackupAge $last.Time $Settings $Now $Max).Hours -gt $Max) { $amp = 'Gelb'; $why = 'nurfehler' }
    }
    [pscustomobject]@{ Amp = $amp; Why = $why; Text = (@($txt) -join ', '); Any = [bool]$all.Count
        Rec = $(switch ($why) {
            'laeuft'    { 'Die Sicherung läuft noch oder wartet auf ihren Start. Nach dem Ende neu prüfen.' }
            'warnung'   { if ([string]$last.Text -like '*Überprüfung fehlgeschlagen') { 'Die Sicherung lief durch, aber die Überprüfung des Images ist fehlgeschlagen: Ziel und Aufgabenprotokoll in der AIP-Konsole prüfen.' } else { 'Letzte Sicherung mit Warnung: Details im Aufgabenprotokoll der AIP-Konsole.' } }
            'nurfehler' { 'AIP schreibt ohne besondere Einstellung nur Fehler ins Windows-Ereignisprotokoll, Erfolge fehlen dort. In der AIP-Konsole unter Einstellungen > Allgemein das Windows-Ereignis für das Ende jeder Aufgabe einschalten.' }
            'alt'       { "Sicherung fehlgeschlagen oder letzte erfolgreiche älter als $Max Stunden$(if ($Settings.BackupSkipFreeDays) { ' an Arbeitstagen' }): Aufgabenprotokoll in der AIP-Konsole prüfen." }
        }) }
}
function Get-DUAipLicenseFinding([object]$Aip, [string]$Computer, [datetime]$Now) {
    $x = Get-DUAipLicense $Aip $Now; if (-not $x) { return }
    $left = if ($x.End) { [int]([math]::Floor((([datetime]$x.End).Date - $Now.Date).TotalDays)) } else { 9999 }
    if ($left -gt 30 -and -not $x.Error) { return }
    # Nach dem Ablauf noch erfolgreich gesichert: Lizenz wurde offenbar verlängert
    if ($left -lt 0 -and @(Get-DUAipEvent $Aip | Where-Object { $_.Result -eq 'Success' -and [datetime]$_.Time -gt ([datetime]$x.End).AddDays(1) }).Count) { if (-not $x.Error) { return }; $left = 9999 }
    $v = @(if ($left -lt 0) { "laut AIP am $(([datetime]$x.End).ToString('dd.MM.yyyy')) abgelaufen" } elseif ($left -le 30) { "läuft laut AIP am $(([datetime]$x.End).ToString('dd.MM.yyyy')) ab" }
           if ($x.Error) { "Online-Aktivierung schlägt fehl, zuletzt $(([datetime]$x.Error).ToString('dd.MM.yyyy HH:mm'))" }) -join ', '
    [pscustomobject]@{ Computer = $Computer.ToUpper(); Id = 'B12'; Pruefung = 'Lizenz ActiveImage Protector'; Ampel = $(if ($left -le 3) { 'Gelb' } else { 'Info' }); Wert = $v
        Empfehlung = $(if ($left -le 3) { 'Die Verlängerung ist bisher nicht angekommen: Lizenz in der AIP-Konsole und im Actiphy-Kundenkonto prüfen. Ohne gültige Lizenz kann die Sicherung ausfallen.' } else { 'Kein Handlungsbedarf, solange der Hersteller die Lizenz selbst verlängert. Gelb wird es ab 3 Tagen vor dem Ablauf.' }); Doku = [string]$script:DUMonDocs.Aip }
}
function Get-DUVmBackupEvent([object]$HostData, [string[]]$Name) {
    # Sicherungsereignisse, die eine VM beim Namen nennen. Namen in Pfaden (\\SERVER\Freigabe) sind Sicherungsziele und kein Nachweis.
    # Allerweltsnamen (VM heißt "Server" oder "Backup") stehen in jedem Ereignistext und beweisen nichts.
    $n = @($Name | Where-Object { $_ -and $_.Length -ge 3 -and $_ -notmatch '^(?i)(backup|sicherung|server|windows|system|host|hyper-?v|service|dienst|task|aufgabe|image|active ?image( protector)?|protector|actiphy|disk|volume|daten|data|full|base|test|neu|new|the|and|virtual machine|vm)$' } | Sort-Object -Unique | ForEach-Object { [regex]::Escape($_) })
    if (-not $n.Count -or -not $HostData -or $HostData.Error -or -not $HostData.PSObject.Properties['Aip'] -or -not $HostData.Aip) { return }
    # Zweite Form: Auftragsname <Host>_<VM>_VM, wie ihn AIP für VMs vergibt. Nur mit beiden Teilen, damit SRV1 nicht für SRV1_ALT gilt.
    $rx = '(?i)(?<![\w\\/-])(' + ($n -join '|') + ')(?![\w\\/-])|(?<![\w\\/-])[a-z0-9-]+_(' + ($n -join '|') + ')_VM(?![\w\\/-])'
    @(Get-DUAipEvent $HostData.Aip | Where-Object { $_ -and [string]$_.Text -match $rx } | Sort-Object Time -Descending)
}
function ConvertTo-DUHostReport {
    <# Sicherungsstand eines Hosts als kurzer Text (höchstens 1000 Zeichen) für den Hyper-V-Datenaustausch mit einer VM. Zeiten in UTC. #>
    param([Parameter(Mandatory)][object]$HostData, [string[]]$VmName, [datetime]$Now = (Get-Date))
    $u = { param($x) if ($x -and ([datetime]$x).Year -gt 2000) { ([datetime]$x).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '' } }
    $two = { param($ev) $l = @($ev | Sort-Object Time -Descending)[0]; $k = @($ev | Where-Object { $_.Result -in 'Success', 'Warning' } | Sort-Object Time -Descending)[0]
        if ($l) { , @((& $u $l.Time), [string]$l.Result, $(if ($k) { & $u $k.Time } else { '' }), $(if ($k) { [string]$k.Result } else { '' })) } }
    $cut = { param($s, $n) $s = [string]$s; if ($s.Length -gt $n) { $s.Substring(0, $n) } else { $s } }
    $o = [ordered]@{ v = 1; at = (& $u $Now); host = (& $cut $HostData.Name 63) }
    if ($HostData.Aip) {
        $o.a = [ordered]@{ n = (& $cut $HostData.Aip.Product 80); r = [int][bool]$HostData.Aip.Running; s = (& $cut (@($HostData.Aip.Services) -join ', ') 120) }
        $e = & $two (Get-DUAipEvent $HostData.Aip); if ($e) { $o.a.e = $e }
        $l = Get-DUAipLicense $HostData.Aip $Now; if ($l) { $o.a.l = @((& $u $l.End), (& $u $l.Error)) }
        $e = & $two (Get-DUVmBackupEvent $HostData $VmName); if ($e) { $o.a.vm = $e }
    }
    if ($HostData.Wsb -and ($HostData.Wsb.LastSuccess -or $HostData.Wsb.LastTime)) { $o.w = @((& $u $HostData.Wsb.LastSuccess), (& $u $HostData.Wsb.LastTime), [string]$HostData.Wsb.LastResult, [int]$HostData.Wsb.Versions) }
    $ve = @($HostData.Veeam | Where-Object { $_ }); if ($ve.Count) { $o.b = & $two $ve; $o.bl = [string]$ve[0].Log } elseif (@($HostData.VeeamSvc).Count) { $o.bs = 1 }
    if (@($HostData.Other).Count) { $o.o = & $cut (@($HostData.Other) -join ', ') 150 }
    ConvertTo-Json -InputObject $o -Depth 4 -Compress
}
function ConvertFrom-DUHostReport {
    <# Meldung des Hosts wieder in Sicherungsdaten umsetzen, dieselbe Form wie eine Abfrage per WinRM. Ungültig = $null. #>
    param([string]$Text, [string]$VmName)
    if (-not $Text) { return }
    try {
        $j = $Text | ConvertFrom-Json -ErrorAction Stop; if ([int]$j.v -ne 1) { return }
        $loc = { param($x) if ($x -is [datetime]) { $x.ToLocalTime() } elseif ($x) { [datetime]::Parse([string]$x, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime() } }
        $evs = { param($e, $txt, $log) if ($e) { [pscustomobject]@{ Time = (& $loc $e[0]); Result = [string]$e[1]; Text = $txt; Log = $log }; if ($e[2]) { [pscustomobject]@{ Time = (& $loc $e[2]); Result = [string]$e[3]; Text = $txt; Log = $log } } } }
        $d = [pscustomobject]@{ Name = [string]$j.host; At = (& $loc $j.at); Wsb = $null; Veeam = @(); VeeamSvc = @(); Shadows = @(); Other = @(); FileHistory = @(); ClientBackup = $null; OneDrive = @(); Aip = $null; Vm = $null }
        if (-not $d.Name -or -not $d.At) { return }
        if ($j.a) { $d.Aip = [pscustomobject]@{ Product = [string]$j.a.n; Services = @([string]$j.a.s | Where-Object { $_ }); Running = [bool]$j.a.r; Events = @(@(& $evs $j.a.e '' '') + @(& $evs $j.a.vm $VmName '') | Where-Object { $_ }) } }
        if ($j.a -and $j.a.l) { $d.Aip | Add-Member -NotePropertyName License -NotePropertyValue ([pscustomobject]@{ End = (& $loc $j.a.l[0]); Error = (& $loc $j.a.l[1]) }) }
        if ($j.w) { $d.Wsb = [pscustomobject]@{ LastSuccess = (& $loc $j.w[0]); LastTime = (& $loc $j.w[1]); LastResult = [string]$j.w[2]; Versions = [int]$j.w[3]; Next = $null; Detailed = '' } }
        if ($j.b) { $d.Veeam = @(& $evs $j.b '' ([string]$j.bl)) } elseif ($j.bs) { $d.VeeamSvc = @('Veeam') }
        if ($j.o) { $d.Other = @([string]$j.o) }
        $d
    } catch { }
}
function Get-DUBackupHostName([object]$Entry, [hashtable]$Settings) {
    # Von wo aus wird diese VM gesichert? Eintrag Monitoring.BackupHost hat Vorrang vor dem Hyper-V-Host, den die VM selbst kennt.
    if (-not $Entry -or -not $Entry.PSObject.Properties['Vm'] -or -not $Entry.Vm) { return '' }
    $n = ([string]$Settings.BackupHost).Trim(); if (-not $n) { $n = ([string]$Entry.Vm.HostName).Trim() }
    if (-not $n -and $Entry.Vm.Report) { $n = [string](ConvertFrom-DUHostReport $Entry.Vm.Report).Name }
    if ($n -notmatch '^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$') { return '' }
    if (($n -split '\.')[0] -eq [string]$Entry.Name) { return '' }
    $n
}
function Get-DUHostBackupFinding {
    <# Sicherung einer VM über ihren Host (testbar). Grün nur, wenn ein Sicherungsereignis die VM nennt; sonst Info, weil der Host zwar sichert, die Auswahl der VMs aber nicht lesbar ist. #>
    param([object]$Entry, [string]$HostName, [object]$HostData, [hashtable]$Settings, [datetime]$Now)
    $hs = ($HostName -split '\.')[0].ToUpper(); $max = [int]$Settings.BackupMaxHours
    $R = { param($amp, $val, $rec, $doc) [pscustomobject]@{ Computer = ([string]$Entry.Name).ToUpper(); Id = 'B10'; Pruefung = 'Sicherung über den Host'; Ampel = $amp; Wert = [string]$val; Empfehlung = [string]$rec; Doku = [string]$doc } }
    $vn = [string]$Entry.Vm.VmName; if (-not $vn) { $vn = [string]$Entry.Name }
    if (-not $HostData -or $HostData.Error) {
        # Host nicht abfragbar (z. B. nicht in der Domäne): zählt seine eigene Meldung an die VM
        $rep = ConvertFrom-DUHostReport $Entry.Vm.Report $vn
        if ($rep -and ($rep.Name -split '\.')[0] -eq $hs) {
            if ([math]::Abs(($Now - $rep.At).TotalHours) -gt 6) { return & $R 'Gelb' "In der VM läuft keine Sicherung. Letzte Meldung von Host $hs $($rep.At.ToString('dd.MM.yyyy HH:mm')), erwartet stündlich" "Auf $hs prüfen, ob die Aufgabe WinDomainToolkit-HostSicherung läuft, sonst Ueberwachung\Host-Sicherung.cmd dort erneut ausführen." '' }
            $HostData = $rep
        } else {
            $why = if ($HostData) { [string]$HostData.Error } else { 'keine Daten' }
            return & $R 'Gelb' "In der VM läuft keine Sicherung. Host $hs konnte nicht geprüft werden: $why" "$(if ($Entry.Vm.Type -eq 'Hyper-V') { "Toolkit-ZIP einmal auf $hs entpacken und dort Ueberwachung\Host-Sicherung.cmd starten: Der Host meldet den Stand dann selbst an seine Server, ohne Domäne und ohne Netzwerkzugriff." } else { "$hs muss in der Domäne und per WinRM erreichbar sein." }) Bis dahin auf $hs prüfen, ob die Sicherung läuft und diesen Server enthält." ''
        }
    }
    # Nennt ein Ereignis die VM selbst, zählt nur dieses
    $ev = @(Get-DUVmBackupEvent $HostData @([string]$Entry.Name, $vn))
    if ($ev.Count) {
        $v = Get-DUAipVerdict $ev $Settings $Now $max
        return & $R $v.Amp "auf $hs, zu dieser VM: $($v.Text)" $(if ($v.Rec) { "Auf ${hs}: $($v.Rec)" }) $script:DUMonDocs.Aip
    }
    $rows = @(Get-DUBackupFindings -Data @($HostData) -Settings $Settings -Now $Now -NoHost)
    $rank = @{ 'Grün' = 0; 'Gelb' = 1; 'Rot' = 2 }
    $best = @($rows | Where-Object { $_.Id -in 'B01', 'B02', 'B09' -and $_.Ampel -ne 'Info' } | Sort-Object { $rank[[string]$_.Ampel] })[0]
    if (-not $best) { $best = @($rows | Where-Object Id -eq 'B03')[0] }
    if (-not $best) { return & $R 'Rot' "Weder in der VM noch auf dem Host $hs wurde eine Sicherung gefunden" "Sicherung auf $hs oder in der VM einrichten. Sichert ein anderer Computer diese VM, dessen Namen in der Konfiguration unter Monitoring.BackupHost eintragen." $script:DUMonDocs.Wsb }
    $txt = "auf $hs, $($best.Pruefung): $($best.Wert)"
    if ($best.Id -eq 'B03') { return & $R 'Info' $txt "Ergebnis in der Konsole auf $hs prüfen, auch ob diese VM enthalten ist." '' }
    if ($best.Ampel -ne 'Grün') { return & $R $best.Ampel $txt "Betrifft die Sicherung des Hosts $hs. $($best.Empfehlung)" $best.Doku }
    & $R 'Info' $txt "Der Host sichert erfolgreich. Ob diese VM in der Sicherung enthalten ist, steht nicht im Protokoll: einmal in der Sicherungskonsole auf $hs nachsehen." $best.Doku
}
function Get-DUBackupFindings {
    <# Bewertet die Sicherungsdaten (testbar). -NoHost: nur eigene Sicherung, ohne Blick auf den Host einer VM. #>
    param([object[]]$Data, [hashtable]$Settings, [datetime]$Now = (Get-Date), [switch]$NoHost)
    if (-not $Settings) { $Settings = Get-DUMonitorSettings $null }
    $max = [int]$Settings.BackupMaxHours
    $byName = @{}; foreach ($x in @($Data)) { if ($x) { $byName[([string]$x.Name -split '\.')[0].ToUpper()] = $x } }
    # Hosts außerhalb der Domäne melden ihre Lizenz über ihre VMs: je Host eine Zeile
    if (-not $NoHost) {
        $seen = @{}
        foreach ($d in @($Data | Where-Object { $_ -and $_.PSObject.Properties['Vm'] -and $_.Vm -and $_.Vm.PSObject.Properties['Report'] -and $_.Vm.Report })) {
            $h = ConvertFrom-DUHostReport $d.Vm.Report; if (-not $h -or -not $h.Aip) { continue }
            $n = ([string]$h.Name -split '\.')[0].ToUpper()
            if ($seen[$n] -or ($byName[$n] -and -not $byName[$n].Error) -or [math]::Abs(($Now - $h.At).TotalHours) -gt 48) { continue }
            $seen[$n] = $true; Get-DUAipLicenseFinding $h.Aip $n $Now
        }
    }
    foreach ($d in @($Data)) {
        $pc = ([string]$d.Name).ToUpper()
        $R = { param($id, $check, $amp, $val, $rec, $doc) [pscustomobject]@{ Computer = $pc; Id = $id; Pruefung = $check; Ampel = $amp; Wert = [string]$val; Empfehlung = [string]$rec; Doku = [string]$doc } }
        if ($d.Error -and $d.PSObject.Properties['HostOnly']) { continue }   # steht schon bei den VMs
        if ($d.Error) { & $R 'B00' 'Erreichbarkeit' 'Gelb' $d.Error 'WinRM prüfen.' ''; continue }
        $found = $false
        # Windows Server-Sicherung: Ist nur das Feature installiert und nie etwas eingerichtet, liefert Windows Datumswerte aus dem Jahr 1. Das zählt nicht als Sicherung.
        $wsb = $null; $real = { param($t) try { if ($t -and ([datetime]$t).Year -gt 2000) { [datetime]$t } } catch { } }
        if ($d.Wsb) {
            $ls = & $real $d.Wsb.LastSuccess; $nx = & $real $d.Wsb.Next
            if ($ls -or $nx -or (& $real $d.Wsb.LastTime)) {
                $age = Get-DUBackupAge $ls $Settings $Now $max; $h = $age.Hours
                $bad = ([string]$d.Wsb.LastResult -notin '', '0')
                $wsb = @{ Amp = 'Grün'; Rec = ''; Last = $ls; Next = $nx; Val = "letzte erfolgreiche: $(if ($ls) { $ls.ToString('dd.MM.yyyy HH:mm') + $age.Note } else { 'keine' }), $($d.Wsb.Versions) Versionen, nächste: $(if ($nx) { $nx.ToString('dd.MM.yyyy HH:mm') } else { 'nicht geplant' })" }
                if (-not $ls -or $h -gt $max) { $wsb.Amp = 'Rot'; $wsb.Rec = "Letzte erfolgreiche Sicherung älter als $max Stunden$(if ($Settings.BackupSkipFreeDays) { " an Arbeitstagen" }): Sicherungsziel, Zeitplan und Ereignisprotokoll (Microsoft-Windows-Backup) prüfen." }
                elseif ($bad) { $wsb.Amp = 'Gelb'; $wsb.Rec = "Letzter Lauf mit Fehler $($d.Wsb.LastResult): $($d.Wsb.Detailed)" }
                if ($wsb.Amp -ne 'Rot') { $found = $true }
            }
        }
        $proof = ''   # andere Sicherung dieses Computers, deren aktueller Erfolg nachgewiesen ist
        if (@($d.Veeam).Count) {
            $found = $true
            $last = @($d.Veeam | Sort-Object Time -Descending)[0]
            $lastOk = @($d.Veeam | Where-Object { $_.Result -in 'Success', 'Warning' } | Sort-Object Time -Descending)[0]
            $age = Get-DUBackupAge $lastOk.Time $Settings $Now $max; $h = $age.Hours
            $amp = 'Grün'; $rec = ''
            if ($last.Result -eq 'Failed' -or $h -gt $max) { $amp = 'Rot'; $rec = "Letzter Veeam-Lauf fehlgeschlagen oder letzte erfolgreiche Sicherung älter als $max Stunden$(if ($Settings.BackupSkipFreeDays) { " an Arbeitstagen" }): Veeam-Konsole prüfen." }
            elseif ($last.Result -eq 'Warning') { $amp = 'Gelb'; $rec = 'Letzter Lauf mit Warnung: Details in der Veeam-Konsole.' }
            $doc = if ($last.Log -eq 'Veeam Backup') { $script:DUMonDocs.VeeamVbr } else { $script:DUMonDocs.Veeam }
            if ($amp -eq 'Grün') { $proof = 'Veeam' }
            & $R 'B02' "Veeam ($($last.Log))" $amp "letzter Lauf $(([datetime]$last.Time).ToString('dd.MM.yyyy HH:mm')): $($last.Result)$(if ($lastOk) { ", letzte erfolgreiche $(([datetime]$lastOk.Time).ToString('dd.MM.yyyy HH:mm'))$($age.Note)" })" $rec $doc
        }
        elseif (@($d.VeeamSvc).Count) { $found = $true; & $R 'B02' 'Veeam' 'Gelb' "Dienst vorhanden ($(@($d.VeeamSvc) -join ', ')), aber kein Auftragsende (Ereignis 190) im Protokoll" 'Prüfen, ob Sicherungsaufträge eingerichtet sind und laufen.' $script:DUMonDocs.Veeam }
        if ($d.PSObject.Properties['Aip'] -and $d.Aip) {
            $found = $true; $a = $d.Aip
            $nm = if ([string]$a.Product) { [string]$a.Product } else { 'ActiveImage Protector' }
            $v = Get-DUAipVerdict @(Get-DUAipEvent $a) $Settings $Now $max
            $svcTxt = if (@($a.Services).Count) { @($a.Services) -join ', ' } else { 'kein Dienst gefunden' }
            if (-not $a.Running) { & $R 'B09' $nm 'Rot' "Dienst läuft nicht: $svcTxt" 'Dienst "ActiveImage Protector Service" starten (Starttyp Automatisch) - ohne Dienst laufen keine geplanten Sicherungen.' $script:DUMonDocs.Aip }
            elseif (-not $v.Any) { & $R 'B09' $nm 'Gelb' "Dienst läuft ($svcTxt), aber kein Sicherungsergebnis im Ereignisprotokoll der letzten 31 Tage" 'Ergebnis in der AIP-Konsole unter Dashboard > Aufgabenprotokoll prüfen; ggf. Ereignisprotokoll-Ausgabe in den Benachrichtigungseinstellungen einschalten.' $script:DUMonDocs.Aip }
            else { if ($v.Amp -eq 'Grün') { $proof = $nm }; & $R 'B09' $nm $v.Amp $v.Text $v.Rec $script:DUMonDocs.Aip }
            if (-not $NoHost) { Get-DUAipLicenseFinding $a $pc $Now }
        }
        foreach ($fh in @($d.FileHistory)) {
            $found = $true; $age = Get-DUBackupAge $fh.Last $Settings $Now $max; $h = $age.Hours
            $amp = 'Grün'; $rec = ''
            if ($fh.Enabled -eq $false) { $amp = 'Gelb'; $rec = 'Dateiversionsverlauf ist eingerichtet, aber ausgeschaltet: in der Systemsteuerung wieder einschalten.' }
            elseif ($h -gt [math]::Max($max, 7 * 24)) { $amp = 'Rot'; $rec = 'Letzte Sicherung des Dateiversionsverlaufs älter als 7 Tage: Sicherungslaufwerk angeschlossen? Systemsteuerung > Dateiversionsverlauf prüfen.' }
            elseif ($h -gt $max) { $amp = 'Gelb'; $rec = "Letzte Sicherung älter als $max Stunden$(if ($Settings.BackupSkipFreeDays) { " an Arbeitstagen" }): Sicherungslaufwerk regelmäßig anschließen." }
            & $R 'B06' "Dateiversionsverlauf ($($fh.User))" $amp "Ziel $(if ($fh.Target) { $fh.Target } else { '?' }), letzte Sicherung $(if ($fh.Last) { ([datetime]$fh.Last).ToString('dd.MM.yyyy HH:mm') + $age.Note } else { 'keine' })" $rec $script:DUMonDocs.FileHistory
        }
        if ($d.ClientBackup -and $d.ClientBackup.LastTime) {
            $found = $true; $ls = $d.ClientBackup.LastSuccess; $h = (Get-DUBackupAge $ls $Settings $Now $max).Hours
            $amp = 'Grün'; $rec = ''
            if ($h -gt [math]::Max($max, 7 * 24)) { $amp = 'Rot'; $rec = 'Letzte erfolgreiche Sicherung ("Sichern und Wiederherstellen") älter als 7 Tage: Zeitplan und Sicherungslaufwerk prüfen.' }
            elseif (-not $d.ClientBackup.LastOk) { $amp = 'Gelb'; $rec = 'Letzter Lauf fehlgeschlagen: Ereignisprotokoll Microsoft-Windows-Backup prüfen.' }
            & $R 'B07' 'Sichern und Wiederherstellen (Windows 7)' $amp "letzte erfolgreiche: $(if ($ls) { ([datetime]$ls).ToString('dd.MM.yyyy HH:mm') } else { 'keine' })" $rec $script:DUMonDocs.WinBackup
        }
        if (@($d.OneDrive).Count) { & $R 'B08' 'OneDrive-Ordnersicherung' 'Info' "Desktop/Dokumente/Bilder werden mit OneDrive synchronisiert: $(@($d.OneDrive) -join ', ')" 'Synchronisation ist keine vollständige Sicherung (Löschungen/Verschlüsselung werden mit übertragen) - zusätzlich eine Sicherung auf ein getrenntes Laufwerk einrichten.' $script:DUMonDocs.WinBackup }
        if (@($d.Other).Count) { $found = $true; & $R 'B03' 'Andere Sicherungssoftware' 'Info' (@($d.Other) -join ', ') 'Ergebnis in der jeweiligen Konsole prüfen (DomainUpdate wertet Windows Server-Sicherung, Veeam und ActiveImage Protector aus).' '' }
        foreach ($sh in @($d.Shadows)) {
            $h = (Get-DUBackupAge $sh.Last $Settings $Now ([int]$Settings.ShadowMaxHours)).Hours
            $amp = 'Grün'; $rec = ''; if ($h -gt [int]$Settings.ShadowMaxHours) { $amp = 'Gelb'; $rec = "Letzte Schattenkopie älter als $($Settings.ShadowMaxHours) Stunden: Zeitplan der Schattenkopien (Vorgängerversionen) prüfen." }
            & $R 'B04' "Schattenkopien $($sh.Volume)" $amp "$($sh.Count) Kopien, letzte $(try { ([datetime]$sh.Last).ToString('dd.MM.yyyy HH:mm') } catch { '?' })" $rec $script:DUMonDocs.Vss
        }
        $adc = $null
        if ($d.PSObject.Properties['AdCopy'] -and $d.AdCopy) {
            # AD-Kopie: Feste Obergrenze 14 Tage, Wochenenden zählen mit. Zählt als Sicherung dieses Domänencontrollers, aber nur, wenn es keine andere gibt.
            $c = $d.AdCopy; $days = if ($c.Last) { ($Now - [datetime]$c.Last).TotalDays } else { 9999 }
            $amp = 'Grün'; $rec = ''
            if ($c.Missing) { $amp = 'Rot'; $rec = "Der Ordner der letzten Kopie fehlt: $($c.Folder). Neue Kopie anlegen: Ueberwachung\AD-Sicherung.cmd, Auswahl J." }
            elseif ($days -gt 14 -and -not (-not $c.Tried -and $c.Since -and ($Now - [datetime]$c.Since).TotalDays -lt 1)) { $amp = 'Rot'; $rec = 'Keine AD-Kopie aus den letzten 14 Tagen: Aufgabe WinDomainToolkit-ADSicherung auf diesem Server prüfen, dann Ueberwachung\AD-Sicherung.cmd, Auswahl J.' }
            elseif (-not $c.Ok -or $days -gt [int]$c.Days + 2) { $amp = 'Gelb'; $rec = 'Letzter Versuch fehlgeschlagen, überfällig oder noch nicht gelaufen. Die Aufgabe versucht es täglich erneut.' }
            $adc = @{ Amp = $amp; Rec = $rec; Val = "Ziel $($c.Target), letzte erfolgreiche $(if ($c.Last) { ([datetime]$c.Last).ToString('dd.MM.yyyy HH:mm') } else { 'keine' })$(if ($c.Text) { ": $($c.Text)" })" }
        }
        $hn = ''; $src = $null
        if (-not $found -and -not $NoHost -and $d.PSObject.Properties['Vm'] -and $d.Vm) {
            $hn = Get-DUBackupHostName $d $Settings
            if ($hn) { $src = $byName[($hn -split '\.')[0].ToUpper()] }
            # Sichert ein anderer geprüfter Server diese VM (z. B. VMware mit ActiveImage Protector)? Nachweis nur, wenn ein Ereignis sie nennt.
            $best = $null
            foreach ($x in @($Data | Where-Object { $_ -and [string]$_.Name -ne [string]$d.Name })) {
                $e = @(Get-DUVmBackupEvent $x @([string]$d.Name, [string]$d.Vm.VmName))[0]
                if ($e -and (-not $best -or [datetime]$e.Time -gt [datetime]$best.Ev.Time)) { $best = @{ Ev = $e; From = $x } }
            }
            if ($best -and (-not $hn -or ($best.Ev.Result -in 'Success', 'Warning' -and (Get-DUBackupAge $best.Ev.Time $Settings $Now $max).Hours -le $max))) { $hn = [string]$best.From.Name; $src = $best.From }
        }
        $hf = @(if ($hn) { Get-DUHostBackupFinding -Entry $d -HostName $hn -HostData $src -Settings $Settings -Now $Now })
        if ($hf.Count -and $hf[0].Ampel -eq 'Grün') { $proof = "Host $(($hn -split '\.')[0].ToUpper())" }
        if ($wsb) {
            # Veraltete Windows-Sicherung neben einer nachgewiesenen anderen: kein Ausfall. Lief sie im letzten Monat noch, ist es eine zweite Sicherung, die gerade ausfällt.
            if ($wsb.Amp -eq 'Rot' -and $proof) {
                $wsb.Amp = $(if ($wsb.Last -and ($Now - $wsb.Last).TotalDays -le 30) { 'Gelb' } else { 'Info' })
                $wsb.Rec = "Dieser Computer wird aktuell anders gesichert ($proof). $(if ($wsb.Amp -eq 'Gelb') { 'Die zusätzliche Windows Server-Sicherung fällt aber seit Kurzem aus: Ziel und Zeitplan prüfen.' } elseif ($wsb.Next) { 'Der alte Zeitplan der Windows Server-Sicherung ist noch aktiv: abschalten, wenn er nicht mehr gebraucht wird.' } else { 'Die Windows Server-Sicherung wird offenbar nicht mehr verwendet.' })"
            }
            & $R 'B01' 'Windows Server-Sicherung' $wsb.Amp $wsb.Val $wsb.Rec $script:DUMonDocs.Wsb
            $found = $true
            if ($hf.Count -and $hf[0].Wert -like 'Weder in der VM*') { $hf = @() }   # steht schon in der Zeile darüber
        }
        # Nirgends eine andere Sicherung: Eine aktuelle AD-Kopie gilt dann als Datensicherung. Eine andere, die fehlschlägt oder zu alt ist, bleibt rot.
        $only = $adc -and $adc.Amp -ne 'Rot' -and -not $found -and (-not $hf.Count -or $hf[0].Wert -like 'Weder in der VM*')
        if ($adc) {
            if ($only) { & $R 'B11' 'Datensicherung: nur AD-Kopie' $adc.Amp "$($adc.Val). Gesichert ist nur das Active Directory, nicht der ganze Server." "$($adc.Rec) Dateien, Programme und Windows dieses Servers sind nicht gesichert. Fallen alle Domänencontroller aus, braucht es eine Abbild- oder Systemstatus-Sicherung.".Trim() '' }
            else { & $R 'B11' 'AD-Kopie (zusätzlich)' $adc.Amp $adc.Val $adc.Rec '' }
        }
        if ($only) { }
        elseif ($hf.Count) { $hf }
        elseif (-not $found) {
            if (Test-DULokal) { & $R 'B05' 'Datensicherung erkannt' 'Rot' 'kein Dateiversionsverlauf, keine Windows-Sicherung, kein Veeam, kein ActiveImage Protector, keine bekannte Sicherungssoftware gefunden' 'Sicherung auf ein externes Laufwerk oder NAS einrichten (z. B. Dateiversionsverlauf oder Veeam Agent Free) und das Laufwerk danach trennen - Schattenkopien und OneDrive-Synchronisation ersetzen keine Sicherung.' $script:DUMonDocs.FileHistory }
            else { & $R 'B05' 'Datensicherung erkannt' 'Rot' 'keine Windows Server-Sicherung, kein Veeam, kein ActiveImage Protector, keine bekannte Sicherungssoftware gefunden' $(if (-not $NoHost -and $d.PSObject.Properties['Vm'] -and $d.Vm) { "Virtuelle Maschine ($($d.Vm.Type)), der Host ist von hier nicht erkennbar. Wird sie von außen gesichert, den Windows-Computer mit der Sicherungssoftware angeben (Fenster Datensicherung, Knopf Sicherungscomputer, oder Ueberwachung.cmd, Auswahl H)$($q = @($Data | Where-Object { $_ -and -not $_.Error -and $_.PSObject.Properties['Aip'] -and $_.Aip } | ForEach-Object { [string]$_.Name }); if ($q) { ". ActiveImage Protector gefunden auf: $($q -join ', ')" }). Sonst Sicherung einrichten." } else { 'Sicherung einrichten (z. B. Windows Server-Sicherung oder Veeam Agent) - Schattenkopien ersetzen keine Sicherung.' }) $script:DUMonDocs.Wsb }
        }
    }
}
function Get-DUBackupHealth {
    <#
    .SYNOPSIS  Prüfung der Datensicherung je Server: Windows Server-Sicherung (Get-WBSummary), Veeam (Ereignis 190), Actiphy ActiveImage Protector, andere Sicherungssoftware, Schattenkopien. Virtuelle Maschinen ohne eigene Sicherung werden über ihren Host bewertet. Nur lesen.
    .EXAMPLE   Get-DUBackupHealth | Format-Table Ampel, Computer, Pruefung, Wert -AutoSize
    #>
    [CmdletBinding()] param([string[]]$ComputerName, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential, [object[]]$Data)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath; $set = Get-DUMonitorSettings $cfg
    if (-not $Data) {
        if (-not $ComputerName -and (Test-DULokal)) { $ComputerName = @($env:COMPUTERNAME) }   # Lokal-Update-Tool: nur dieser Computer
        if (-not $ComputerName) {
            $ctx = Get-DUAdContext
            $ComputerName = @(Search-DUAd -Base $ctx.Dn -Filter '(&(objectCategory=computer)(operatingSystem=*Server*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))' -Props 'dNSHostName', 'name' | ForEach-Object { if ($_.dNSHostName) { [string]$_.dNSHostName } else { [string]$_.name } } | Where-Object { $_ } | Sort-Object -Unique)
        }
        Write-DULog "Datensicherung: $(@($ComputerName).Count) Server per WinRM …"
        $Data = @(foreach ($r in @(Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:BackupBlock -Credential $Credential)) { if ($r.Ok) { $r.Data } else { [pscustomobject]@{ Name = ($r.ComputerName -split '\.')[0]; Error = [string]$r.Error } } })
        # Hosts virtueller Maschinen, die noch nicht dabei sind (gezielte Prüfung einzelner Server). Nur Computer aus dem AD oder aus der eigenen
        # Konfiguration: der Hostname stammt aus der VM und soll keine Anmeldung an beliebigen Adressen auslösen.
        $have = @($Data | ForEach-Object { ([string]$_.Name -split '\.')[0] })
        $more = @($Data | ForEach-Object { Get-DUBackupHostName $_ $set } | Where-Object { $_ -and ($_ -split '\.')[0] -notin $have } | Sort-Object { ($_ -split '\.')[0] } -Unique)
        foreach ($hn in $more) {
            $short = ($hn -split '\.')[0]; $target = ''
            if ($hn -eq ([string]$set.BackupHost).Trim()) { $target = $hn }
            elseif (-not (Test-DULokal)) {
                try { $c = @(Search-DUAd -Base (Get-DUAdContext).Dn -Filter "(&(objectCategory=computer)(name=$short))" -Props 'dNSHostName', 'name')[0]; if ($c) { $target = if ($c.dNSHostName) { [string]$c.dNSHostName } else { [string]$c.name } } } catch { }
            }
            if (-not $target) { $Data += [pscustomobject]@{ Name = $short; HostOnly = $true; Error = 'kein Computer dieser Domäne' }; continue }
            Write-DULog "Datensicherung: Host $target der virtuellen Maschinen per WinRM …"
            $r = @(Invoke-DUOnTargets -ComputerName $target -ScriptBlock $script:BackupBlock -Credential $Credential)[0]
            $Data += if ($r -and $r.Ok) { $r.Data } else { [pscustomobject]@{ Name = $short; HostOnly = $true; Error = $(if ($r) { [string]$r.Error } else { 'keine Antwort' }) } }
        }
    }
    $f = @(Get-DUBackupFindings -Data $Data -Settings $set)
    Write-DULog ("Datensicherung: {0} Rot, {1} Gelb" -f @($f | Where-Object Ampel -eq 'Rot').Count, @($f | Where-Object Ampel -eq 'Gelb').Count)
    $f
}

# ------------------------------ Update-Priorisierung (Übersicht) ------------------------------
function Get-DULatestDetails {
    # Letzter Stand je Computer aus den Läufen der letzten x Tage (Details.csv)
    param([hashtable]$Config, [int]$Days = 30)
    $seen = @{}; $rows = New-Object System.Collections.Generic.List[object]
    $dirs = @(Get-ChildItem -Path $Config.Reporting.OutputPath -Directory -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-$Days) -and (Test-Path (Join-Path $_.FullName 'Details.csv')) } | Sort-Object Name -Descending)
    foreach ($d in $dirs) {
        $csv = @(Import-Csv -Path (Join-Path $d.FullName 'Details.csv') -Delimiter ';' -Encoding UTF8)
        $here = @($csv | ForEach-Object { ([string]$_.ComputerName).ToUpper() } | Sort-Object -Unique)
        foreach ($r in $csv) { $c = ([string]$r.ComputerName).ToUpper(); if ($seen.ContainsKey($c) -and $seen[$c] -ne $d.Name) { continue }; $r | Add-Member -NotePropertyName Lauf -NotePropertyValue $d.Name -Force; $rows.Add($r) }
        foreach ($c in $here) { if (-not $seen.ContainsKey($c)) { $seen[$c] = $d.Name } }
    }
    $rows
}
function Get-DUVulnOverview {
    <#
    .SYNOPSIS  Offene Updates/Pakete aller Computer nach Dringlichkeit: P1 (aktiv ausgenutzt, CISA KEV, mit Frist) bis P4, EPSS, betroffene Computer. Grundlage: letzter Lauf je Computer (30 Tage).
    .EXAMPLE   Get-DUVulnOverview | Format-Table Prioritaet, Name, Computer, KEV, Frist, EPSS -AutoSize
    #>
    [CmdletBinding()] param([string]$ConfigPath, [hashtable]$Config, [object[]]$Details, [object[]]$Kev, [datetime]$Now = (Get-Date))
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath; $set = Get-DUMonitorSettings $cfg
    if (-not $Details) { $Details = @(Get-DULatestDetails -Config $cfg -Days ([int]$set.RunDays)) }
    $open = @($Details | Where-Object { [string]$_.Result -notlike 'Succeeded*' })
    if (-not $open) { return }
    if (@($open | Where-Object { -not $_.Priority }).Count) { try { Add-DUVulnPriority -Details $open -Config $cfg } catch { Write-DULog "Priorisierung: $($_.Exception.Message)" 'WARN' } }
    $kevMap = @{}
    if (-not $Kev) { try { $kf = Update-DUVulnFeed -Config $cfg; $Kev = @((Get-Content $kf -Raw -Encoding UTF8 | ConvertFrom-Json).vulnerabilities) } catch { } }
    foreach ($k in @($Kev)) { $kevMap[[string]$k.cveID] = $k }
    $res = @(foreach ($g in @($open | Group-Object { "$($_.Type)|$(if ($_.Id) { $_.Id } else { $_.Name })" })) {
        $f = $g.Group[0]
        $pr = @($g.Group | ForEach-Object { [string]$_.Priority } | Where-Object { $_ } | Sort-Object)[0]
        $kevs = @($g.Group | ForEach-Object { ([string]$_.KEV) -split ',' } | Where-Object { $_ } | Sort-Object -Unique)
        $due = @($kevs | ForEach-Object { if ($kevMap[$_]) { [string]$kevMap[$_].dueDate } } | Where-Object { $_ } | Sort-Object)[0]
        $ep = 0.0; foreach ($x in $g.Group) { try { if ([double]$x.EPSS -gt $ep) { $ep = [double]$x.EPSS } } catch { } }
        $pcs = @($g.Group | ForEach-Object { ([string]$_.ComputerName -split '\.')[0].ToUpper() } | Sort-Object -Unique)
        $amp = 'Info'
        if ($pr -like 'P1*') { $amp = 'Rot' } elseif ($pr -like 'P2*') { $amp = 'Gelb' }
        $over = ''; if ($due) { try { if ([datetime]$due -lt $Now) { $over = 'Frist überschritten' } } catch { } }
        $cve = @($g.Group | ForEach-Object { ([string]$_.CVEs) -split '[,; ]+' } | Where-Object { $_ -match '^CVE-' } | Sort-Object -Unique)
        $link = if ($f.Type -eq 'WindowsUpdate' -and $f.Id) { "https://support.microsoft.com/help/$(([string]$f.Id) -replace '^KB', '')" } elseif ($kevs) { $script:DUMonDocs.Kev } else { '' }
        [pscustomobject]@{ Ampel = $amp; Prioritaet = $(if ($pr) { $pr } else { 'P4 Niedrig' }); Typ = [string]$f.Type; Id = [string]$f.Id; Name = [string]$f.Name; Anzahl = $pcs.Count; Computer = ($pcs -join ', ')
                           KEV = ($kevs -join ', '); Frist = [string]$due; FristStatus = $over; EPSS = [math]::Round($ep, 3); Schweregrad = [string]$f.Severity; CVEs = (@($cve | Select-Object -First 10) -join ', ')
                           Hinweis = [string]$f.VulnNote; Doku = $link }
    })
    $res | Sort-Object Prioritaet, @{ e = { -[double]$_.EPSS } }, @{ e = { -$_.Anzahl } }
}

function Export-DUMonitorReport {
    <#
    .SYNOPSIS  Gemeinsamer Bericht: Update-Priorisierung, Zertifikate, Datensicherung (HTML/CSV), optional per Mail/Teams (Send-DUMessage) - z. B. als geplanter Task.
    .EXAMPLE   Export-DUMonitorReport -Send
    #>
    [CmdletBinding()] param([switch]$Send, [switch]$OnlyIssues, [string]$Path, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $v = @(); $c = @(); $b = @()
    try { $v = @(Get-DUVulnOverview -Config $cfg) } catch { Write-DULog "Übersicht Updates: $($_.Exception.Message)" 'WARN' }
    try { $c = @(Get-DUCertificateHealth -Config $cfg -Credential $Credential) } catch { Write-DULog "Zertifikate: $($_.Exception.Message)" 'WARN' }
    try { $b = @(Get-DUBackupHealth -Config $cfg -Credential $Credential) } catch { Write-DULog "Datensicherung: $($_.Exception.Message)" 'WARN' }
    if ($OnlyIssues) { $v = @($v | Where-Object { $_.Ampel -in 'Rot', 'Gelb' }); $c = @($c | Where-Object { $_.Ampel -in 'Rot', 'Gelb' }); $b = @($b | Where-Object { $_.Ampel -in 'Rot', 'Gelb' }) }
    if (-not $Path) { $Path = Join-Path $cfg.Reporting.OutputPath ("Ueberwachung_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmm')) }
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    $v | Export-Csv (Join-Path $Path 'Updates-Prioritaet.csv') -Delimiter ';' -NoTypeInformation -Encoding UTF8
    $c | Export-Csv (Join-Path $Path 'Zertifikate.csv') -Delimiter ';' -NoTypeInformation -Encoding UTF8
    $b | Export-Csv (Join-Path $Path 'Datensicherung.csv') -Delimiter ';' -NoTypeInformation -Encoding UTF8
    $enc = { param($t) [Net.WebUtility]::HtmlEncode([string]$t) }
    $col = @{ Rot = '#EF9A9A'; Gelb = '#FFE082'; 'Grün' = '#A5D6A7'; Info = '#E3F2FD' }
    $tbl = { param($rows, $cols) "<table><tr>$((@($cols | ForEach-Object { "<th>$_</th>" })) -join '')</tr>" + ((@($rows | ForEach-Object { $r = $_; "<tr>" + ((@($cols | ForEach-Object { if ($_ -eq 'Ampel') { "<td style='background:$($col[$r.Ampel]);font-weight:600'>$($r.Ampel)</td>" } else { "<td>$(& $enc $r.$_)</td>" } })) -join '') + "</tr>" })) -join '') + '</table>' }
    $html = @"
<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>Überwachung</title><style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222;font-size:13px}h1{color:#1f4e79}h2{background:#1f4e79;color:#fff;padding:6px 10px;margin-top:28px}
table{border-collapse:collapse;margin:6px 0 12px;width:100%}td,th{border:1px solid #ccc;padding:4px 7px;text-align:left;vertical-align:top}th{background:#eef3f8}.m{color:#777;font-size:11px}
</style></head><body><h1>Überwachung: Updates, Zertifikate, Datensicherung</h1><p class="m">Erstellt $(Get-Date -Format 'dd.MM.yyyy HH:mm') mit DomainUpdate</p>
<h2>Offene Updates nach Dringlichkeit ($($v.Count))</h2>$(& $tbl $v @('Ampel', 'Prioritaet', 'Name', 'Anzahl', 'Computer', 'KEV', 'Frist', 'FristStatus', 'EPSS'))
<h2>Zertifikate ($(@($c | Where-Object { $_.Ampel -in 'Rot', 'Gelb' }).Count) auffällig)</h2>$(& $tbl @($c | Where-Object { $_.Ampel -ne 'Grün' }) @('Ampel', 'Quelle', 'Name', 'Ablauf', 'Tage', 'Empfehlung'))
<h2>Datensicherung</h2>$(& $tbl $b @('Ampel', 'Computer', 'Pruefung', 'Wert', 'Empfehlung'))
</body></html>
"@
    $hf = Join-Path $Path 'Ueberwachung.html'
    [IO.File]::WriteAllText($hf, $html, (New-Object Text.UTF8Encoding($true)))
    if ($Send) {
        $lines = @("Updates: $(@($v | Where-Object Ampel -eq 'Rot').Count) P1 (aktiv ausgenutzt), $(@($v | Where-Object Ampel -eq 'Gelb').Count) P2",
                   "Zertifikate: $(@($c | Where-Object Ampel -eq 'Rot').Count) abgelaufen/unter $((Get-DUMonitorSettings $cfg).CertWarnDays) Tagen, $(@($c | Where-Object Ampel -eq 'Gelb').Count) bald",
                   "Datensicherung: $(@($b | Where-Object Ampel -eq 'Rot').Count) Rot, $(@($b | Where-Object Ampel -eq 'Gelb').Count) Gelb")
        try { Send-DUMessage -Title 'DomainUpdate: Überwachung' -Lines $lines -Attachments @($hf) -Config $cfg } catch { Write-DULog "Versand: $($_.Exception.Message)" 'WARN' }
    }
    Get-Item -LiteralPath $Path
}
