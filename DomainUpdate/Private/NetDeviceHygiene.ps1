# =============================================================================
# DomainUpdate v4.6 - Netzwerkgeräte und Fernwartungskarten (Switches, Router, Firewalls, NAS, iDRAC/iLO/BMC):
# Hersteller/Modell/Firmware (SNMP, Weboberfläche, Redfish-Dienststamm ohne Anmeldung), Lücken (CISA KEV),
# unsichere Dienste, Zertifikate, OOB im Benutzernetz, Standard-Zugangsdaten NUR als Hinweis (nie ausprobiert).
# Treiber/BIOS der Windows-Geräte (WinRM) und optional Dell Command | Update.
# =============================================================================

# Herstellerseiten (per Websuche geprüft, 13.12.2026). Default = Werkseinstellung laut Hersteller (nur Hinweis).
$script:DUNetVendors = @(
    [pscustomobject]@{ Name = 'Dell iDRAC'; Match = '(?i)idrac|integrated dell remote'; Kev = '(?i)^dell'; Oob = $true; Link = 'https://www.dell.com/support/home'; Default = 'root / calvin (ältere iDRAC), neuere: Kennwort auf dem Etikett' }
    [pscustomobject]@{ Name = 'HPE iLO'; Match = '(?i)\bilo\b|integrated lights-out'; Kev = '(?i)^hp|hewlett'; Oob = $true; Link = 'https://www.hpe.com/us/en/support.html'; Default = 'Administrator / Kennwort auf dem Etikett' }
    [pscustomobject]@{ Name = 'Lenovo XClarity'; Match = '(?i)xclarity|\bxcc\b|\bimm2?\b'; Kev = '(?i)lenovo'; Oob = $true; Link = ''; Default = 'USERID / PASSW0RD' }
    [pscustomobject]@{ Name = 'Supermicro BMC'; Match = '(?i)supermicro|megarac|\bbmc\b|\bipmi\b'; Kev = '(?i)supermicro|ami'; Oob = $true; Link = 'https://www.supermicro.com/support/resources/bios_ipmi.php?type=BMC'; Default = 'ADMIN / ADMIN (ältere), neuere: Kennwort auf dem Etikett' }
    [pscustomobject]@{ Name = 'HPE Aruba'; Match = '(?i)aruba|procurve|instant on|\bhp j\d{4}|\b2530-|\b2930'; Kev = '(?i)aruba|^hp|hewlett'; Oob = $false; Link = 'https://www.hpe.com/us/en/support/networking.html'; Default = 'manager bzw. admin ohne Kennwort' }
    [pscustomobject]@{ Name = 'Cisco'; Match = '(?i)cisco|catalyst|meraki|\bios\b'; Kev = '(?i)^cisco'; Oob = $false; Link = 'https://software.cisco.com/download/home'; Default = 'je nach Modell (z. B. cisco / cisco bei Small Business)' }
    [pscustomobject]@{ Name = 'Ubiquiti'; Match = '(?i)ubiquiti|unifi|ubnt|edgeswitch|edgerouter|\busw\b|\budm\b'; Kev = '(?i)ubiquiti'; Oob = $false; Link = 'https://ui.com/eu/en/download/releases/firmware'; Default = 'ubnt / ubnt (ältere Geräte)' }
    [pscustomobject]@{ Name = 'Fortinet'; Match = '(?i)forti(gate|os|switch|ap|net)'; Kev = '(?i)fortinet'; Oob = $false; Link = 'https://docs.fortinet.com/document/fortigate/7.4.2/administration-guide/102085'; Default = 'admin ohne Kennwort' }
    [pscustomobject]@{ Name = 'Sophos'; Match = '(?i)sophos|cyberoam|\bsfos\b|\bxgs?\b'; Kev = '(?i)sophos'; Oob = $false; Link = 'https://sophos.com/de-de/support/downloads/firewall-installers'; Default = 'admin, beim Einrichten festgelegt' }
    [pscustomobject]@{ Name = 'Zyxel'; Match = '(?i)zyxel|zywall|\busg\b'; Kev = '(?i)zyxel'; Oob = $false; Link = 'https://support.zyxel.eu/hc/en-us/articles/360002868600'; Default = 'admin / 1234' }
    [pscustomobject]@{ Name = 'LANCOM'; Match = '(?i)lancom|\blcos\b'; Kev = '(?i)lancom'; Oob = $false; Link = 'https://my.lancom-systems.com/downloads'; Default = 'ohne Kennwort bis zur Erstkonfiguration' }
    [pscustomobject]@{ Name = 'AVM FRITZ!Box'; Match = '(?i)fritz|avm'; Kev = '(?i)^avm'; Oob = $false; Link = 'https://download.avm.de/fritzbox/'; Default = 'Kennwort auf dem Etikett' }
    [pscustomobject]@{ Name = 'DrayTek'; Match = '(?i)draytek|vigor'; Kev = '(?i)draytek'; Oob = $false; Link = 'https://draytek.com/support/latest-firmwares'; Default = 'admin / admin' }
    [pscustomobject]@{ Name = 'TP-Link'; Match = '(?i)tp-?link|omada|jetstream'; Kev = '(?i)tp-?link'; Oob = $false; Link = 'https://www.tp-link.com/uk/support/download/?type=smb'; Default = 'admin / admin' }
    [pscustomobject]@{ Name = 'Netgear'; Match = '(?i)netgear|prosafe'; Kev = '(?i)netgear'; Oob = $false; Link = ''; Default = 'admin / password' }
    [pscustomobject]@{ Name = 'MikroTik'; Match = '(?i)mikrotik|routeros'; Kev = '(?i)mikrotik'; Oob = $false; Link = 'https://mikrotik.com/software'; Default = 'admin ohne Kennwort (ältere RouterOS)' }
    [pscustomobject]@{ Name = 'Synology'; Match = '(?i)synology|diskstation|\bdsm\b'; Kev = '(?i)synology'; Oob = $false; Link = 'https://www.synology.com/knowledgebase/DSM/help/DSM/AdminCenter/system_dsmupdate'; Default = 'admin, beim Einrichten festgelegt' }
    [pscustomobject]@{ Name = 'QNAP'; Match = '(?i)qnap|\bqts\b'; Kev = '(?i)qnap'; Oob = $false; Link = 'https://www.qnap.com/de/download'; Default = 'admin (neuere: Kennwort = MAC-Adresse ohne Trennzeichen)' }
    [pscustomobject]@{ Name = 'Dell'; Match = '(?i)\bdell\b|powerconnect|powerswitch'; Kev = '(?i)^dell'; Oob = $false; Link = 'https://www.dell.com/support/home'; Default = 'je nach Modell' }
)
$script:DUNetKevUrl = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'

function Get-DUNetDeviceSettings([hashtable]$Config) {
    $s = @{ KevMonths = 24; CertWarnDays = 30; Community = 'public'; Snmp = $true; TimeoutMs = 3000; Exclude = @(); IncludeTypes = '' ; DriverAgeYears = 3; BiosAgeYears = 2 }
    if ($Config -and $Config.Network -and $Config.Network.SnmpCommunity) { $s.Community = [string]$Config.Network.SnmpCommunity }
    if ($Config -and $Config.Network -and $Config.Network.Snmp -eq $false) { $s.Snmp = $false }
    if ($Config -and $Config.NetDeviceHealth) { foreach ($k in @($Config.NetDeviceHealth.Keys)) { $s[$k] = $Config.NetDeviceHealth[$k] } }
    $s
}
function Get-DUNetVendor([string]$Text) {
    foreach ($v in $script:DUNetVendors) { if ($Text -match $v.Match) { return $v } }
    $null
}

function Invoke-DURawHttp {
    <#
    .SYNOPSIS  Einfache HTTP(S)-GET-Anfrage ohne Zertifikatsprüfung (für Geräte mit selbstsigniertem Zertifikat). Liefert Status, Header, Body, Zertifikat.
               Ohne -Credential keine Anmeldung. Läuft synchron (kein Hintergrund-Thread, PS 5.1-sicher).
    #>
    param([Parameter(Mandatory)][string]$IP, [int]$Port = 443, [string]$Path = '/', [switch]$Tls, [int]$TimeoutMs = 3000, [pscredential]$Credential, [int]$MaxBytes = 262144)
    $res = [ordered]@{ Ok = $false; Status = 0; Headers = @{}; Body = ''; Cert = $null; Error = '' }
    $tcp = New-Object System.Net.Sockets.TcpClient
    try {
        $a = $tcp.BeginConnect($IP, $Port, $null, $null)
        if (-not $a.AsyncWaitHandle.WaitOne($TimeoutMs, $false) -or -not $tcp.Connected) { throw 'keine Verbindung' }
        $tcp.EndConnect($a)
        $stream = $tcp.GetStream(); $stream.ReadTimeout = $TimeoutMs; $stream.WriteTimeout = $TimeoutMs
        if ($Tls) {
            $cb = [System.Net.Security.RemoteCertificateValidationCallback] { param($s, $c, $ch, $e) $true }
            $ssl = New-Object System.Net.Security.SslStream($stream, $false, $cb)
            $ssl.ReadTimeout = $TimeoutMs; $ssl.WriteTimeout = $TimeoutMs
            $ssl.AuthenticateAsClient($IP)
            if ($ssl.RemoteCertificate) { $res.Cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $ssl.RemoteCertificate }
            $stream = $ssl
        }
        $req = "GET $Path HTTP/1.1`r`nHost: $IP`r`nUser-Agent: DomainUpdate`r`nAccept: */*`r`nConnection: close`r`n"
        if ($Credential) { $req += "Authorization: Basic $([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("$($Credential.UserName):$($Credential.GetNetworkCredential().Password)")))`r`n" }
        $req += "`r`n"
        $b = [Text.Encoding]::ASCII.GetBytes($req); $stream.Write($b, 0, $b.Length); $stream.Flush()
        $ms = New-Object System.IO.MemoryStream; $buf = New-Object byte[] 8192
        while ($ms.Length -lt $MaxBytes) { $n = 0; try { $n = $stream.Read($buf, 0, $buf.Length) } catch { break }; if ($n -le 0) { break }; $ms.Write($buf, 0, $n) }
        $all = [Text.Encoding]::UTF8.GetString($ms.ToArray())
        $sep = $all.IndexOf("`r`n`r`n")
        if ($sep -lt 0) { throw 'keine gültige HTTP-Antwort' }
        $head = $all.Substring(0, $sep) -split "`r`n"; $body = $all.Substring($sep + 4)
        if ($head[0] -match '^HTTP/\d\.\d\s+(\d+)') { $res.Status = [int]$Matches[1] }
        foreach ($h in @($head | Select-Object -Skip 1)) { $i = $h.IndexOf(':'); if ($i -gt 0) { $res.Headers[$h.Substring(0, $i).Trim().ToLower()] = $h.Substring($i + 1).Trim() } }
        if ($res.Headers['transfer-encoding'] -match 'chunked') {
            $sb = New-Object System.Text.StringBuilder; $pos = 0
            while ($pos -lt $body.Length) {
                $e = $body.IndexOf("`r`n", $pos); if ($e -lt 0) { break }
                $len = 0; try { $len = [Convert]::ToInt32(($body.Substring($pos, $e - $pos) -split ';')[0].Trim(), 16) } catch { break }
                if ($len -le 0) { break }
                $take = [math]::Min($len, $body.Length - $e - 2); [void]$sb.Append($body.Substring($e + 2, $take)); $pos = $e + 2 + $len + 2
            }
            $body = $sb.ToString()
        }
        $res.Body = $body; $res.Ok = $true
    }
    catch { $res.Error = $_.Exception.Message }
    finally { $tcp.Close() }
    [pscustomobject]$res
}

function ConvertTo-DUCertInfo {
    param($Cert, [datetime]$Now = (Get-Date))
    if (-not $Cert) { return $null }
    [pscustomobject]@{ Subject = [string]$Cert.Subject; Issuer = [string]$Cert.Issuer; NotAfter = $Cert.NotAfter; Days = [int]([datetime]$Cert.NotAfter - $Now).TotalDays
                       SelfSigned = ([string]$Cert.Subject -eq [string]$Cert.Issuer); Thumbprint = [string]$Cert.Thumbprint }
}

function Get-DUNetDeviceProbe {
    # Erkennung eines Geräts: SNMP (sysDescr, ENTITY-MIB), Weboberfläche (Titel/Server), Redfish-Dienststamm, iLO-xmldata. Keine Anmeldung.
    param([Parameter(Mandatory)][string]$IP, [string]$OpenPorts, [hashtable]$Settings)
    if (-not $Settings) { $Settings = Get-DUNetDeviceSettings $null }
    $op = @(([string]$OpenPorts -split '[,; ]+') | Where-Object { $_ -match '^\d+$' } | ForEach-Object { [int]$_ })
    $o = [ordered]@{ IP = $IP; Snmp = $false; Descr = ''; SnmpName = ''; Firmware = ''; Title = ''; Server = ''; Redfish = $null; Oob = ''; OobFirmware = ''; Cert = $null; HttpOnly = $false; Open = $op }
    if ($Settings.Snmp) {
        $b = @{}; try { $b = Get-DUSnmp -IP $IP -Community $Settings.Community -TimeoutMs 1000 -Oid '1.3.6.1.2.1.1.1.0', '1.3.6.1.2.1.1.5.0', '1.3.6.1.2.1.47.1.1.1.1.9.1', '1.3.6.1.2.1.47.1.1.1.1.10.1', '1.3.6.1.2.1.47.1.1.1.1.13.1' } catch { }
        if ($b.Count) {
            $o.Snmp = $true; $o.Descr = ([string]$b['1.3.6.1.2.1.1.1.0'] -replace '\s+', ' ').Trim(); $o.SnmpName = [string]$b['1.3.6.1.2.1.1.5.0']
            $f = [string]$b['1.3.6.1.2.1.47.1.1.1.1.10.1']; if (-not $f) { $f = [string]$b['1.3.6.1.2.1.47.1.1.1.1.9.1'] }
            if (-not $f) { $f = Get-DUFirmwareFromText $o.Descr }
            $o.Firmware = ([string]$f).Trim()
        }
    }
    $tlsPort = @(@(443, 8443, 4443, 10443) | Where-Object { $_ -in $op })[0]
    $webPort = @(@(80, 8080, 8000) | Where-Object { $_ -in $op })[0]
    $o.HttpOnly = [bool]($webPort -and -not $tlsPort)
    $page = $null
    if ($tlsPort) { $page = Invoke-DURawHttp -IP $IP -Port $tlsPort -Tls -TimeoutMs $Settings.TimeoutMs; if ($page.Cert) { $o.Cert = ConvertTo-DUCertInfo $page.Cert } }
    if ((-not $page -or -not $page.Ok) -and $webPort) { $page = Invoke-DURawHttp -IP $IP -Port $webPort -TimeoutMs $Settings.TimeoutMs }
    if ($page -and $page.Ok) {
        if ($page.Body -match '(?is)<title[^>]*>\s*(.*?)\s*</title>') { $o.Title = ([Net.WebUtility]::HtmlDecode($Matches[1]) -replace '\s+', ' ').Trim() }
        $o.Server = [string]$page.Headers['server']
    }
    if ($tlsPort -eq 443) {
        $rf = Invoke-DURawHttp -IP $IP -Port 443 -Tls -Path '/redfish/v1/' -TimeoutMs $Settings.TimeoutMs
        if ($rf.Ok -and $rf.Status -eq 200 -and $rf.Body -match '^\s*\{') {
            try {
                $j = $rf.Body | ConvertFrom-Json
                $mt = ''; $mf = ''
                try { $m = @($j.Oem.Hpe.Manager)[0]; if ($m) { $mt = [string]$m.ManagerType; $mf = [string]$m.ManagerFirmwareVersion } } catch { }
                $o.Redfish = [pscustomobject]@{ Vendor = [string]$j.Vendor; Product = [string]$j.Product; Version = [string]$j.RedfishVersion; ManagerType = $mt; ManagerFirmware = $mf }
                $o.Oob = @(@([string]$j.Product, $mt, [string]$j.Vendor) | Where-Object { $_ })[0]
                if (-not $o.Oob) { $o.Oob = 'Redfish-Verwaltungskarte' }
                $o.OobFirmware = $mf
            } catch { }
        }
        if (($o.Oob -match '(?i)ilo|hpe' -or $o.Title -match '(?i)ilo|lights-out') -and -not $o.OobFirmware) {
            $x = Invoke-DURawHttp -IP $IP -Port 443 -Tls -Path '/xmldata?item=all' -TimeoutMs $Settings.TimeoutMs
            if ($x.Ok -and $x.Body -match '<FWRI>\s*([^<]+)</FWRI>') { $o.OobFirmware = $Matches[1].Trim(); if ($x.Body -match '<PN>\s*([^<]+)</PN>') { $o.Oob = $Matches[1].Trim() } }
        }
    }
    if (-not $o.Oob -and "$($o.Title) $($o.Server)" -match '(?i)idrac|integrated lights-out|\bilo\b|xclarity|megarac|supermicro|\bbmc\b|ipmi') { $o.Oob = $o.Title }
    [pscustomobject]$o
}
function Get-DUFirmwareFromText([string]$Text) {
    # Versionsangabe aus sysDescr/Titel (z. B. "Version 15.2(7)E", "revision YA.16.10.0012", "V4.80(ABML.1)", "RouterOS 7.14", "LCOS 10.50")
    $t = [string]$Text
    foreach ($rx in @('(?i)\bVersion\s+([0-9][\w.()\-]*)', '(?i)\brevision\s+([A-Z]{0,3}\.?[0-9][\w.\-]*)', '(?i)\b(?:firmware|fw)[:\s]+v?([0-9][\w.()\-]*)', '(?i)RouterOS\s+v?([0-9][\w.]*)', '(?i)\bLCOS\s+([0-9][\w.\-]*)', '(?i)\bV([0-9]+\.[0-9]+\([A-Z0-9.]+\))', '(?i)\bv([0-9]+\.[0-9]+(\.[0-9]+)+)\b', '\b([0-9]+\.[0-9]+\.[0-9]{2,}(\.[0-9]+)?)\b')) {
        if ($t -match $rx) { return $Matches[1] }
    }
    ''
}

function Get-DUNetDeviceSource {
    # Geräte aus der letzten Netzwerkdokumentation (oder neuem Scan) ohne Windows-PCs und Drucker
    param([hashtable]$Config, [switch]$Rescan, [string[]]$IP)
    $net = @()
    if ($IP) { $net = @(foreach ($i in $IP) { [pscustomobject]@{ IP = $i; Name = ''; Mac = ''; Vendor = ''; Type = 'angegeben'; OpenPorts = ((@(21, 22, 23, 80, 443, 8080, 8443) | Where-Object { Test-DUTcpPort -IP $i -Port $_ -TimeoutMs 500 }) -join ', '); Network = ''; IsGateway = $false } }) }
    elseif ($Rescan) { $net = @(Invoke-DUNetworkScan -Config $Config) }
    else {
        $doc = $null; try { $doc = Get-DUDomainDoc -Cached -Config $Config } catch { }
        if ($doc -and $doc.Network) { $net = @($doc.Network) } else { Write-DULog 'Keine Netzwerkdokumentation vorhanden - starte Netzwerkscan …'; $net = @(Invoke-DUNetworkScan -Config $Config) }
    }
    $all = @($net)
    $dev = @($net | Where-Object { [string]$_.Type -notlike 'Windows*' -and [string]$_.Type -ne 'Drucker' })
    [pscustomobject]@{ Devices = $dev; All = $all }
}

function Get-DUNetDeviceHealthData {
    param([object[]]$Devices, [hashtable]$Settings)
    foreach ($d in @($Devices)) {
        if ($d.IP -in @($Settings.Exclude)) { continue }
        $p = Get-DUNetDeviceProbe -IP $d.IP -OpenPorts ([string]$d.OpenPorts) -Settings $Settings
        [pscustomobject]@{ IP = [string]$d.IP; Name = [string]$d.Name; Mac = [string]$d.Mac; MacVendor = [string]$d.Vendor; Type = [string]$d.Type; Network = [string]$d.Network; IsGateway = [bool]$d.IsGateway; Probe = $p }
    }
}

function Get-DUNetDeviceHealthFindings {
    <# Bewertet Netzwerkgeräte (testbar). Ergebnis: Geraet, IP, Typ, Hersteller, Id, Bereich, Pruefung, Ampel, Wert, Empfehlung, Doku, HerstellerLink, Standardzugang #>
    param([Parameter(Mandatory)][object[]]$Data, [object[]]$All, [hashtable]$Settings, [object[]]$Kev, [datetime]$Now = (Get-Date))
    if (-not $Settings) { $Settings = Get-DUNetDeviceSettings $null }
    $out = New-Object System.Collections.Generic.List[object]
    $clientNets = @($All | Where-Object { [string]$_.Type -like 'Windows*' -and $_.Network } | ForEach-Object { [string]$_.Network } | Sort-Object -Unique)
    $since = $Now.AddMonths(-[int]$Settings.KevMonths).ToString('yyyy-MM-dd')
    foreach ($d in @($Data)) {
        $p = $d.Probe
        $text = "$($p.Descr) $($p.Title) $($p.Server) $($p.Oob) $(if ($p.Redfish) { "$($p.Redfish.Vendor) $($p.Redfish.Product)" }) $($d.MacVendor) $($d.Name)"
        $ven = Get-DUNetVendor $text
        $gname = if ($d.Name) { "$($d.Name) ($($d.IP))" } else { [string]$d.IP }
        $typ = [string]$d.Type; if ($p.Oob) { $typ = "Fernwartung ($($p.Oob))" }
        $vn = ''; $vl = ''; $def = ''
        if ($ven) { $vn = $ven.Name; $vl = $ven.Link; $def = $ven.Default }
        $model = @(@($p.Descr, $p.Title, $(if ($p.Redfish) { $p.Redfish.Product })) | Where-Object { $_ })[0]
        $q = if ($vn) { "$vn $(([string]$model -split '[,;]')[0])".Trim() } else { ([string]$model -split '[,;]')[0] }
        if ($q.Length -gt 60) { $q = $q.Substring(0, 60) }
        $nvd = ''; if ($q) { $nvd = 'https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&search_type=all&query=' + [uri]::EscapeDataString($q) }
        $F = { param($id, $area, $check, $amp, $val, $rec, $doc)
            if (-not $doc) { $doc = $vl }; if (-not $doc) { $doc = $nvd }
            $out.Add([pscustomobject]@{ Geraet = $gname; IP = [string]$d.IP; Typ = $typ; Hersteller = $vn; Id = $id; Bereich = $area; Pruefung = $check; Ampel = $amp; Wert = [string]$val; Empfehlung = [string]$rec
                                        Doku = [string]$doc; HerstellerLink = $vl; Standardzugang = $def; NvdLink = $nvd }) }
        # N00 Info
        $info = @(); if ($vn) { $info += $vn } elseif ($d.MacVendor) { $info += "MAC: $($d.MacVendor)" }
        if ($model) { $info += $model }; if ($d.IsGateway) { $info += 'Gateway' }
        & $F 'N00' 'Information' 'Gerät' 'Info' (($info -join ' - ').Trim()) '' ''
        # N01 Firmware
        $fw = if ($p.OobFirmware) { $p.OobFirmware } else { $p.Firmware }
        if ($fw) { & $F 'N01' 'Firmware' 'Firmware-Stand' 'Info' "Firmware $fw" "Mit der aktuellen Version beim Hersteller vergleichen und über die Weboberfläche bzw. das Herstellerwerkzeug aktualisieren (vorher Konfiguration sichern).$(if ($vl) { " Download: $vl" })" '' }
        else { & $F 'N01' 'Firmware' 'Firmware-Stand' 'Info' $(if ($p.Snmp) { 'Version nicht im SNMP-Text' } else { 'nicht lesbar (SNMP aus oder andere Community)' }) "Firmware in der Weboberfläche ablesen; SNMP v2c/v3 nur lesend aktivieren und Community in Network.SnmpCommunity eintragen.$(if ($vl) { " Download: $vl" })" '' }
        # N02 Schwachstellen (KEV)
        if ($ven -and $Kev) {
            $kv = @($Kev | Where-Object { [string]$_.vendorProject -match $ven.Kev -and [string]$_.dateAdded -ge $since } | Sort-Object dateAdded -Descending)
            $words = @(($text.ToLower() -split '[^a-z0-9]+') | Where-Object { $_.Length -ge 4 })
            $hit = @($kv | Where-Object { $pw = @((([string]$_.product).ToLower() -split '[^a-z0-9]+') | Where-Object { $_.Length -ge 4 -and $_ -notin 'cisco', 'fortinet', 'zyxel', 'software', 'devices', 'multiple', 'firmware' }); [bool]@($pw | Where-Object { $words -contains $_ }) })
            if ($hit) { & $F 'N02' 'Sicherheit' 'Aktiv ausgenutzte Lücken (CISA KEV)' 'Rot' "$($hit.Count) KEV-Einträge passen zu diesem Produkt, z. B. $((@($hit | Select-Object -First 3 | ForEach-Object { "$($_.cveID) ($($_.product), Frist $($_.dueDate))" })) -join ', ')" "Firmware sofort auf den aktuellen Stand bringen, Verwaltungszugang aus dem Internet sperren. Alle Lücken: $nvd" $script:DUNetKevUrl }
            elseif ($kv) { & $F 'N02' 'Sicherheit' 'Aktiv ausgenutzte Lücken (CISA KEV)' 'Gelb' "$($kv.Count) KEV-Einträge für $vn in $($Settings.KevMonths) Monaten (anderes Produkt?), z. B. $((@($kv | Select-Object -First 2 | ForEach-Object { "$($_.cveID) ($($_.product))" })) -join ', ')" "Prüfen, ob das Modell betroffen ist; Firmware aktuell halten. Lücken zum Modell: $nvd" $script:DUNetKevUrl }
            else { & $F 'N02' 'Sicherheit' 'Aktiv ausgenutzte Lücken (CISA KEV)' 'Grün' "keine KEV-Einträge für $vn in $($Settings.KevMonths) Monaten" "Weitere Lücken: $nvd" $script:DUNetKevUrl }
        }
        # N03 Verwaltungsdienste
        $bad = @(); $op = @($p.Open)
        if (23 -in $op) { $bad += 'Telnet (23)' }; if (21 -in $op) { $bad += 'FTP (21)' }; if ($p.HttpOnly) { $bad += 'Weboberfläche nur per HTTP' }
        if ($p.Snmp -and $Settings.Community -eq 'public') { $bad += "SNMP-Community 'public'" }
        if ($bad) { & $F 'N03' 'Sicherheit' 'Unsichere Verwaltungsdienste' 'Gelb' ($bad -join '; ') 'Telnet/FTP abschalten, nur SSH und HTTPS zur Verwaltung, SNMPv3 oder eigene Community (nur lesen).' '' }
        elseif ($op) { & $F 'N03' 'Sicherheit' 'Unsichere Verwaltungsdienste' 'Grün' "offen: $($op -join ', ')" '' '' }
        # N04 Standardzugang (nur Hinweis)
        if ($def -and (@($op | Where-Object { $_ -in 22, 23, 80, 443, 8080, 8443, 4443, 10443 }).Count)) { & $F 'N04' 'Sicherheit' 'Standard-Zugangsdaten (Hinweis)' 'Info' "Werkseinstellung laut Hersteller: $def" 'Nur Hinweis - DomainUpdate probiert Zugangsdaten nie aus. Sicherstellen, dass das Kennwort geändert ist und eigene Admin-Konten genutzt werden.' '' }
        # N05 Fernwartungskarte
        if ($p.Oob) {
            $inClient = ($d.Network -and $clientNets -contains [string]$d.Network)
            if ($inClient) { & $F 'N05' 'Fernwartung' 'Fernwartungskarte (OOB) im Benutzernetz' 'Gelb' "$($p.Oob) im Netz $($d.Network) - dort sind auch Arbeitsstationen" 'iDRAC/iLO/BMC in ein eigenes Verwaltungsnetz (VLAN) legen, nur für Admins erreichbar; Firmware aktuell halten.' '' }
            else { & $F 'N05' 'Fernwartung' 'Fernwartungskarte (OOB) im Benutzernetz' 'Grün' "$($p.Oob) - eigenes Netz $($d.Network)" '' '' }
        }
        # N06 Zertifikat der Weboberfläche
        if ($p.Cert) {
            $c = $p.Cert
            if ($c.Days -lt 0) { & $F 'N06' 'Zertifikat' 'Zertifikat der Weboberfläche' 'Rot' "abgelaufen am $(([datetime]$c.NotAfter).ToString('dd.MM.yyyy')) ($($c.Subject))" 'Zertifikat erneuern (Weboberfläche des Geräts bzw. eigene Zertifizierungsstelle).' '' }
            elseif ($c.Days -le [int]$Settings.CertWarnDays) { & $F 'N06' 'Zertifikat' 'Zertifikat der Weboberfläche' 'Gelb' "läuft in $($c.Days) Tagen ab ($(([datetime]$c.NotAfter).ToString('dd.MM.yyyy')))" 'Rechtzeitig erneuern.' '' }
            elseif ($c.SelfSigned) { & $F 'N06' 'Zertifikat' 'Zertifikat der Weboberfläche' 'Info' "selbstsigniert, gültig bis $(([datetime]$c.NotAfter).ToString('dd.MM.yyyy'))" 'Optional: Zertifikat der eigenen Zertifizierungsstelle einspielen (keine Browser-Warnung, Schutz vor Täuschung).' '' }
            else { & $F 'N06' 'Zertifikat' 'Zertifikat der Weboberfläche' 'Grün' "gültig bis $(([datetime]$c.NotAfter).ToString('dd.MM.yyyy')), Aussteller $($c.Issuer)" '' '' }
        }
    }
    $out
}

function Get-DUNetDeviceCachePath([hashtable]$Config) { $WhatIfPreference = $false; $d = Join-Path (Get-DUVulnCacheDir $Config) 'NetDeviceHealth'; New-Item -ItemType Directory -Path $d -Force -WhatIf:$false | Out-Null; Join-Path $d 'letzte-pruefung.json' }

function Get-DUNetDeviceHealth {
    <#
    .SYNOPSIS  Netzwerkgeräte und Fernwartungskarten prüfen (Hersteller, Firmware, KEV-Lücken, unsichere Dienste, Zertifikat, OOB-Netz, Standardzugang nur als Hinweis).
    .PARAMETER Rescan  Netzwerk neu scannen (sonst Geräte aus der letzten Netzwerkdokumentation).
    .PARAMETER IP      Nur diese Geräte prüfen.
    .PARAMETER Cached  Letzte Prüfung anzeigen.
    .EXAMPLE   Get-DUNetDeviceHealth | Format-Table Ampel, Geraet, Pruefung, Wert -AutoSize
    #>
    [CmdletBinding()] param([switch]$Rescan, [string[]]$IP, [switch]$Cached, [string]$ConfigPath, [hashtable]$Config, [object[]]$Data, [object[]]$All, [object[]]$Kev)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath; $set = Get-DUNetDeviceSettings $cfg; $cp = Get-DUNetDeviceCachePath $cfg
    if ($Cached) {
        if (-not (Test-Path $cp)) { throw 'Noch keine Prüfung der Netzwerkgeräte vorhanden: Get-DUNetDeviceHealth ohne -Cached ausführen.' }
        $j = Get-Content $cp -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($f in @($j.Findings)) { $f | Add-Member -NotePropertyName Geprueft -NotePropertyValue ([datetime]$j.Created) -Force; $f }
        return
    }
    if (-not $Data) {
        $src = Get-DUNetDeviceSource -Config $cfg -Rescan:$Rescan -IP $IP
        $All = @($src.All)
        Write-DULog "Netzwerkgeräte: $(@($src.Devices).Count) Gerät(e) werden geprüft (SNMP, Weboberfläche, Redfish - ohne Anmeldung) …"
        $Data = @(Get-DUNetDeviceHealthData -Devices $src.Devices -Settings $set)
    }
    if (-not $Kev) { try { $kf = Update-DUVulnFeed -Config $cfg; $Kev = @((Get-Content $kf -Raw -Encoding UTF8 | ConvertFrom-Json).vulnerabilities) } catch { Write-DULog "KEV-Katalog nicht abrufbar: $($_.Exception.Message)" 'WARN' } }
    $find = @(Get-DUNetDeviceHealthFindings -Data $Data -All $All -Settings $set -Kev $Kev)
    $order = @{ Rot = 0; Gelb = 1; Info = 2; 'Grün' = 3 }
    $find = @($find | Sort-Object IP, @{ e = { if ($_.Id -eq 'N00') { -1 } else { $order[$_.Ampel] } } }, Id)
    try { [pscustomobject]@{ Created = (Get-Date).ToString('o'); Findings = $find } | ConvertTo-Json -Depth 4 | Set-Content -Path $cp -Encoding UTF8 } catch { Write-DULog "Prüfung Netzwerkgeräte speichern: $($_.Exception.Message)" 'WARN' }
    Write-DULog ("Netzwerkgeräte: {0} Gerät(e), {1} Rot, {2} Gelb" -f @($Data).Count, @($find | Where-Object Ampel -eq 'Rot').Count, @($find | Where-Object Ampel -eq 'Gelb').Count)
    $find
}

function Get-DUOobFirmware {
    <#
    .SYNOPSIS  Firmware-Stände eines Servers über seine Fernwartungskarte (Redfish: iDRAC, iLO, XClarity, Supermicro): BIOS, RAID, Netzwerkkarten, Netzteile usw.
               Braucht ein Konto der Karte (nur lesen genügt). Kennwort wird nicht gespeichert oder protokolliert.
    .EXAMPLE   Get-DUOobFirmware -IP 192.168.1.20 -Credential (Get-Credential)
    #>
    [CmdletBinding()] param([Parameter(Mandatory)][string]$IP, [Parameter(Mandatory)][pscredential]$Credential, [int]$TimeoutMs = 8000)
    $r = Invoke-DURawHttp -IP $IP -Port 443 -Tls -Path '/redfish/v1/UpdateService/FirmwareInventory' -Credential $Credential -TimeoutMs $TimeoutMs
    if (-not $r.Ok) { throw "$IP : $($r.Error)" }
    if ($r.Status -eq 401) { throw "$IP : Anmeldung abgelehnt (Benutzer/Kennwort prüfen)" }
    if ($r.Status -ne 200) { throw "$IP : Redfish antwortet mit Status $($r.Status)" }
    $list = $r.Body | ConvertFrom-Json
    foreach ($m in @($list.Members)) {
        $u = [string]$m.'@odata.id'; if (-not $u) { continue }
        $x = Invoke-DURawHttp -IP $IP -Port 443 -Tls -Path $u -Credential $Credential -TimeoutMs $TimeoutMs
        if (-not $x.Ok -or $x.Status -ne 200) { continue }
        try { $j = $x.Body | ConvertFrom-Json } catch { continue }
        if ($u -match '(?i)/(Previous|Installed-0-|Available)') { if ($u -match '(?i)Previous|Available') { continue } }
        [pscustomobject]@{ IP = $IP; Komponente = [string]$j.Name; Version = [string]$j.Version; Aktualisierbar = $j.Updateable; Datum = [string]$j.ReleaseDate; Id = [string]$j.Id }
    }
}

# ------------------------------ Treiber und BIOS (Windows) ------------------------------
$script:DriverInventoryBlock = {
    $o = [ordered]@{ Name = $env:COMPUTERNAME; Manufacturer = ''; Model = ''; Bios = ''; BiosDate = $null; Drivers = @(); Dcu = '' }
    try { $cs = Get-CimInstance Win32_ComputerSystem; $o.Manufacturer = [string]$cs.Manufacturer; $o.Model = [string]$cs.Model } catch { }
    try { $b = Get-CimInstance Win32_BIOS; $o.Bios = [string]$b.SMBIOSBIOSVersion; $o.BiosDate = $b.ReleaseDate } catch { }
    try {
        foreach ($d in @(Get-CimInstance Win32_PnPSignedDriver -ErrorAction Stop | Where-Object { $_.DriverProviderName -and $_.DriverProviderName -notmatch '^Microsoft' -and $_.DeviceClass -in 'NET', 'DISPLAY', 'SCSIADAPTER', 'HDC', 'SYSTEM', 'MEDIA', 'BLUETOOTH', 'USB', 'FIRMWARE', 'NETTRANS', 'SECURITYDEVICES' })) {
            $o.Drivers += [pscustomobject]@{ Device = [string]$d.DeviceName; Class = [string]$d.DeviceClass; Provider = [string]$d.DriverProviderName; Version = [string]$d.DriverVersion; Date = $d.DriverDate }
        }
    } catch { }
    foreach ($p in @("$env:ProgramFiles\Dell\CommandUpdate\dcu-cli.exe", "${env:ProgramFiles(x86)}\Dell\CommandUpdate\dcu-cli.exe")) { if ($p -and (Test-Path -LiteralPath $p)) { $o.Dcu = $p; break } }
    [pscustomobject]$o
}
function Get-DUDriverInventory {
    <#
    .SYNOPSIS  Treiber (ohne Microsoft-Treiber) und BIOS-Stand der Windows-Geräte per WinRM, mit Altersbewertung und Herstellerlink. Ändert nichts.
    .EXAMPLE   Get-DUDriverInventory -ComputerName HOST01 | Format-Table Ampel, Computer, Pruefung, Wert -AutoSize
    #>
    [CmdletBinding()] param([Parameter(Mandatory)][string[]]$ComputerName, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential, [object[]]$Data, [datetime]$Now = (Get-Date))
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath; $set = Get-DUNetDeviceSettings $cfg
    if (-not $Data) {
        $Data = @(foreach ($r in @(Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:DriverInventoryBlock -Credential $Credential)) {
            if ($r.Ok) { $r.Data } else { [pscustomobject]@{ Name = ($r.ComputerName -split '\.')[0].ToUpper(); Error = [string]$r.Error } } })
    }
    foreach ($d in $Data) {
        $pc = ([string]$d.Name).ToUpper()
        if ($d.Error) { [pscustomobject]@{ Computer = $pc; Id = 'D00'; Pruefung = 'Erreichbarkeit'; Ampel = 'Gelb'; Wert = $d.Error; Empfehlung = 'WinRM prüfen.'; Doku = '' }; continue }
        $link = ''; if ($d.Manufacturer -match '(?i)dell') { $link = 'https://www.dell.com/support/home' } elseif ($d.Manufacturer -match '(?i)^hp|hewlett') { $link = if ($d.Manufacturer -match '(?i)enterprise') { 'https://www.hpe.com/us/en/support.html' } else { 'https://support.hp.com/drivers' } } elseif ($d.Manufacturer -match '(?i)supermicro') { $link = 'https://www.supermicro.com/support/resources/bios_ipmi.php?type=BMC' }
        $bd = $null; try { if ($d.BiosDate) { $bd = [datetime]$d.BiosDate } } catch { }
        $amp = 'Grün'; $rec = ''
        if ($bd -and ($Now - $bd).TotalDays -gt 365 * [int]$set.BiosAgeYears) { $amp = 'Gelb'; $rec = "BIOS/UEFI älter als $($set.BiosAgeYears) Jahre: beim Hersteller nach Update suchen (Sicherheitskorrekturen, z. B. Secure Boot/CPU)." }
        [pscustomobject]@{ Computer = $pc; Id = 'D01'; Pruefung = 'BIOS/UEFI'; Ampel = $amp; Wert = "$($d.Manufacturer) $($d.Model), BIOS $($d.Bios)$(if ($bd) { " vom $($bd.ToString('dd.MM.yyyy'))" })"; Empfehlung = $rec; Doku = $link }
        $old = @($d.Drivers | Where-Object { $dt = $null; try { $dt = [datetime]$_.Date } catch { }; $dt -and ($Now - $dt).TotalDays -gt 365 * [int]$set.DriverAgeYears })
        $txt = @($old | Sort-Object Class | Select-Object -First 15 | ForEach-Object { "$($_.Device) ($($_.Provider) $($_.Version), $(([datetime]$_.Date).ToString('yyyy')))" }) -join '; '
        if ($old) { [pscustomobject]@{ Computer = $pc; Id = 'D02'; Pruefung = "Treiber älter als $($set.DriverAgeYears) Jahre"; Ampel = 'Gelb'; Wert = "$($old.Count) von $(@($d.Drivers).Count): $txt"; Empfehlung = 'Aktuelle Treiber beim Geräte- bzw. Komponentenhersteller holen (Netzwerk, Grafik, Speicher zuerst).'; Doku = $link } }
        else { [pscustomobject]@{ Computer = $pc; Id = 'D02'; Pruefung = "Treiber älter als $($set.DriverAgeYears) Jahre"; Ampel = 'Grün'; Wert = "keine ($(@($d.Drivers).Count) Treiber geprüft)"; Empfehlung = ''; Doku = $link } }
        if ($d.Manufacturer -match '(?i)dell') { [pscustomobject]@{ Computer = $pc; Id = 'D03'; Pruefung = 'Dell Command | Update'; Ampel = $(if ($d.Dcu) { 'Info' } else { 'Info' }); Wert = $(if ($d.Dcu) { 'installiert - Suche nach neuen Treibern/BIOS möglich (Invoke-DUDellCommandUpdate)' } else { 'nicht installiert' }); Empfehlung = $(if ($d.Dcu) { '' } else { 'Dell Command | Update installieren (z. B. per winget: Dell.CommandUpdate), dann kann DomainUpdate neue Treiber/BIOS suchen und installieren.' }); Doku = 'https://www.dell.com/support/home' } }
    }
}

$script:DcuBlock = {
    param([string]$Mode)
    $exe = @(@("$env:ProgramFiles\Dell\CommandUpdate\dcu-cli.exe", "${env:ProgramFiles(x86)}\Dell\CommandUpdate\dcu-cli.exe") | Where-Object { $_ -and (Test-Path -LiteralPath $_) })[0]
    if (-not $exe) { throw 'Dell Command | Update ist nicht installiert.' }
    $rep = Join-Path $env:SystemRoot 'Temp\DomainUpdate-DCU'; New-Item -ItemType Directory -Path $rep -Force | Out-Null
    if ($Mode -eq 'Apply') { $out = & $exe /applyUpdates -reboot=disable -outputLog="$rep\apply.log" 2>&1 }
    else { $out = & $exe /scan -report="$rep" -outputLog="$rep\scan.log" 2>&1 }
    $code = $LASTEXITCODE
    $ups = @()
    $xml = Join-Path $rep 'DCUApplicableUpdates.xml'
    if ($Mode -ne 'Apply' -and (Test-Path $xml)) { try { [xml]$x = Get-Content $xml -Raw; foreach ($u in @($x.updates.update)) { $ups += [pscustomobject]@{ Name = [string]$u.name; Version = [string]$u.version; Kategorie = [string]$u.category; Dringlichkeit = [string]$u.urgency } } } catch { } }
    [pscustomobject]@{ Computer = $env:COMPUTERNAME; Mode = $Mode; ExitCode = $code; Updates = $ups; Output = (@($out | Select-Object -Last 15) -join "`n") }
}
function Invoke-DUDellCommandUpdate {
    <#
    .SYNOPSIS  Dell Command | Update auf Dell-Geräten: neue Treiber/BIOS/Firmware suchen (-Scan, ändert nichts) oder installieren (-Apply, ohne Neustart; Rückfrage).
    .EXAMPLE   Invoke-DUDellCommandUpdate -ComputerName PC02 -Scan
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string[]]$ComputerName, [switch]$Scan, [switch]$Apply, [pscredential]$Credential)
    $mode = 'Scan'; if ($Apply) { $mode = 'Apply' }
    if ($Apply -and -not $PSCmdlet.ShouldProcess(($ComputerName -join ', '), 'Dell-Updates (Treiber/BIOS/Firmware) installieren - ohne Neustart; BIOS wird beim nächsten Neustart eingespielt')) { return }
    foreach ($r in @(Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:DcuBlock -ArgumentList @($mode) -Credential $Credential)) {
        if ($r.Ok) { Write-DULog "$($r.ComputerName) : Dell Command Update $mode | Exit $($r.Data.ExitCode), $(@($r.Data.Updates).Count) Update(s)" 'OK'; $r.Data }
        else { Write-DULog "$($r.ComputerName) : Dell Command Update $mode | FEHLER: $($r.Error)" 'ERROR'; [pscustomobject]@{ Computer = $r.ComputerName; Mode = $mode; ExitCode = -1; Updates = @(); Output = $r.Error } }
    }
}

function Export-DUNetDeviceHealthReport {
    <#
    .SYNOPSIS  Bericht der Prüfung der Netzwerkgeräte (HTML/PDF/CSV) mit Ampel, Empfehlung und Herstellerlink.
    .EXAMPLE   Export-DUNetDeviceHealthReport -Cached -Format Html,Pdf -Open
    #>
    [CmdletBinding()]
    param([ValidateSet('Html', 'Pdf', 'Csv')][string[]]$Format = @('Html', 'Csv'), [string]$Path, [switch]$Open, [switch]$Cached, [string]$ConfigPath, [hashtable]$Config)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $ga = @{ Config = $cfg }; if ($Cached) { $ga.Cached = $true }
    $find = @(Get-DUNetDeviceHealth @ga)
    if (-not $Path) { $Path = Join-Path $cfg.Reporting.OutputPath ("Netzwerkgeraete-Pruefung_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmm')) }
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    $files = @()
    if ('Csv' -in $Format) { $f1 = Join-Path $Path 'Netzwerkgeraete.csv'; $find | Select-Object Geraet, IP, Typ, Hersteller, Id, Ampel, Pruefung, Wert, Empfehlung, Doku, HerstellerLink | Export-Csv -Path $f1 -Delimiter ';' -NoTypeInformation -Encoding UTF8; $files += $f1 }
    if ('Html' -in $Format -or 'Pdf' -in $Format) {
        $enc = { param($t) [Net.WebUtility]::HtmlEncode([string]$t) }
        $col = @{ Rot = '#EF9A9A'; Gelb = '#FFE082'; 'Grün' = '#A5D6A7'; Info = '#E3F2FD' }
        $sec = foreach ($g in @($find | Group-Object Geraet)) {
            $rows = foreach ($x in $g.Group) { $l = ''; if ($x.Doku) { $l = "<a href='$(& $enc $x.Doku)'>Link</a>" }
                "<tr><td style='background:$($col[$x.Ampel]);font-weight:600'>$($x.Ampel)</td><td>$(& $enc $x.Pruefung)<br><span class='m'>$($x.Id)</span></td><td>$(& $enc $x.Wert)</td><td>$(& $enc $x.Empfehlung)</td><td>$l</td></tr>" }
            "<h2>$(& $enc $g.Name) <span class='m' style='color:#dde'>$(& $enc $g.Group[0].Typ)</span></h2><table><tr><th>Ampel</th><th>Prüfung</th><th>Ergebnis</th><th>Empfehlung</th><th>Link</th></tr>$($rows -join '')</table>" }
        $html = @"
<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>Netzwerkgeräte</title><style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222;font-size:13px}h1{color:#1f4e79}h2{background:#1f4e79;color:#fff;padding:6px 10px;margin-top:28px}
table{border-collapse:collapse;margin:6px 0 12px;width:100%}td,th{border:1px solid #ccc;padding:4px 7px;text-align:left;vertical-align:top}th{background:#eef3f8}.m{color:#777;font-size:11px}
@media print{body{margin:0;font-size:10px}table{font-size:9px}tr{page-break-inside:avoid}td{print-color-adjust:exact;-webkit-print-color-adjust:exact}}@page{size:A4 landscape;margin:10mm}
</style></head><body><h1>Netzwerkgeräte und Fernwartungskarten</h1><p class="m">Erstellt $(Get-Date -Format 'dd.MM.yyyy HH:mm') mit DomainUpdate. Standard-Zugangsdaten sind nur Hinweise - sie werden nie ausprobiert.</p>
$($sec -join "`n")
</body></html>
"@
        $hf = Join-Path $Path 'Netzwerkgeraete.html'
        [IO.File]::WriteAllText($hf, $html, (New-Object Text.UTF8Encoding($true)))
        if ('Html' -in $Format) { $files += $hf }
        if ('Pdf' -in $Format) { try { $files += (ConvertTo-DUPdf -HtmlPath $hf -PdfPath (Join-Path $Path 'Netzwerkgeraete.pdf')).FullName } catch { Write-DULog "PDF: $($_.Exception.Message)" 'WARN' } }
    }
    if ($Open) { $h = @($files | Where-Object { $_ -like '*.html' })[0]; if ($h) { Start-Process $h } }
    Get-Item -LiteralPath $Path
}
