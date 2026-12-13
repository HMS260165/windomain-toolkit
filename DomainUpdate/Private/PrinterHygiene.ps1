# =============================================================================
# DomainUpdate v4.5 - Druckerhygiene: Benennung, AD-Veröffentlichung, Nutzung, Treiber, Firmware,
# Schwachstellen (CISA KEV), Point and Print, Anschlüsse, Netzwerkdienste, Warteschlangen.
# Jede Empfehlung mit Microsoft- bzw. Herstellerlink. Korrekturen: Vorschau, Rückfrage, Sicherung.
# Standard-Zugangsdaten werden NIE ausprobiert - nur als Hinweis genannt.
# =============================================================================

$script:DUPrnDocs = @{
    P01 = 'https://learn.microsoft.com/en-us/powershell/module/printmanagement/set-printer'
    P02 = 'https://learn.microsoft.com/en-us/powershell/module/printmanagement/set-printer'
    P03 = 'https://learn.microsoft.com/en-us/powershell/module/printmanagement/set-printer'
    P04 = 'https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil'
    P05 = 'https://learn.microsoft.com/en-us/windows-hardware/drivers/print/v4-printer-driver'
    P07 = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'
    P10 = 'https://learn.microsoft.com/en-us/powershell/module/printmanagement/remove-printjob'
    S01 = 'https://learn.microsoft.com/en-us/defender-for-identity/security-assessment-print-spooler'
    S02 = 'https://support.microsoft.com/kb/5005652'
    S03 = 'https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil'
    S04 = 'https://learn.microsoft.com/en-us/powershell/module/printmanagement/remove-printerdriver'
    S05 = 'https://learn.microsoft.com/en-us/windows/modern-print/windows-protected-print-mode/windows-protected-print-mode'
}

# Herstellerseiten (per Websuche geprüft, 13.12.2026). Download = Treiber/Firmware, Security = Sicherheitshinweise.
$script:DUPrnVendors = @(
    [pscustomobject]@{ Name = 'HP'; Match = '(?i)\bhp\b|hewlett|laserjet|officejet|pagewide|designjet'; Kev = '(?i)^hp$|hewlett'; Download = 'https://support.hp.com/drivers'; Security = 'https://www.support.hp.com/rs-en/security-bulletins' }
    [pscustomobject]@{ Name = 'Brother'; Match = '(?i)brother'; Kev = '(?i)brother'; Download = 'https://www.brother.com/apps/ps/en'; Security = '' }
    [pscustomobject]@{ Name = 'Kyocera'; Match = '(?i)kyocera|ecosys|taskalfa'; Kev = '(?i)kyocera'; Download = 'https://kyoceradocumentsolutions.us/en/support.html'; Security = '' }
    [pscustomobject]@{ Name = 'Canon'; Match = '(?i)canon|imagerunner|i-sensys'; Kev = '(?i)canon'; Download = 'https://www.canon.de/support/business/'; Security = '' }
    [pscustomobject]@{ Name = 'Ricoh'; Match = '(?i)ricoh|aficio|nrg\b|lanier|savin'; Kev = '(?i)ricoh'; Download = 'https://support.ricoh.com/bbv2/html/dr_ut_d/new/index.htm'; Security = '' }
    [pscustomobject]@{ Name = 'Lexmark'; Match = '(?i)lexmark'; Kev = '(?i)lexmark'; Download = 'https://support.lexmark.com/en_gb/support/download.html'; Security = '' }
    [pscustomobject]@{ Name = 'Xerox'; Match = '(?i)xerox|versalink|altalink|workcentre|phaser'; Kev = '(?i)xerox'; Download = ''; Security = 'https://security.business.xerox.com/' }
    [pscustomobject]@{ Name = 'Konica Minolta'; Match = '(?i)konica|minolta|bizhub|develop ineo|\bineo\b'; Kev = '(?i)konica'; Download = 'https://konicaminolta.eu/eu-en/support'; Security = '' }
    [pscustomobject]@{ Name = 'Epson'; Match = '(?i)epson'; Kev = '(?i)epson'; Download = 'https://www.epson.eu/support/?lng=de-DE'; Security = '' }
)
$script:DUPrnKevProduct = '(?i)print|laserjet|officejet|pagewide|mfp|multifunction|bizhub|imagerunner|i-sensys|ecosys|taskalfa|versalink|altalink|workcentre|phaser|aficio|web ?image|copier'

$script:DUPrnFixes = [ordered]@{
    Publish      = @{ Text = 'Freigegebene Drucker im AD veröffentlichen (Set-Printer -Published). Benutzer finden sie dann über "Drucker hinzufügen" im Verzeichnis. Alte Einstellung wird gesichert.' }
    PrintLogOn   = @{ Text = 'Druckprotokoll Microsoft-Windows-PrintService/Operational einschalten (20 MB, wevtutil). Danach wird erfasst, wann welcher Drucker zuletzt benutzt wurde.' }
    ClearOldJobs = @{ Text = 'Druckaufträge löschen, die älter als {1} Stunden sind (hängende Aufträge blockieren oft die ganze Warteschlange).' }
    PnPRestrict  = @{ Text = 'Point and Print absichern: RestrictDriverInstallationToAdministrators = 1, NoWarningNoElevationOnInstall = 0 (KB5005652). Dauerhaft besser per GPO setzen.' }
    DriverRemove = @{ Text = 'Nicht verwendete Druckertreiber vom Druckserver entfernen (Remove-PrinterDriver, der Treiberspeicher bleibt). Die Liste wird gesichert.' }
    SpoolerOffDc = @{ Text = 'Druckwarteschlange (Spooler) auf dem Domänencontroller beenden und deaktivieren - nur wenn dort keine Drucker freigegeben sind.'; Hart = $true }
}

function Get-DUPrinterHealthSettings([hashtable]$Config) {
    $s = @{ UnusedDays = 90; JobHours = 24; DriverAgeYears = 4; TonerWarn = 10; NameMaxLen = 30; Snmp = $true; PortCheck = $true; Community = 'public'; Exclude = @() }
    if ($Config -and $Config.Network -and $Config.Network.SnmpCommunity) { $s.Community = [string]$Config.Network.SnmpCommunity }
    if ($Config -and $Config.Network -and $Config.Network.Snmp -eq $false) { $s.Snmp = $false }
    if ($Config -and $Config.PrinterHealth) { foreach ($k in @($Config.PrinterHealth.Keys)) { $s[$k] = $Config.PrinterHealth[$k] } }
    $s
}

function ConvertTo-DUSafeName([string]$Text) {
    # Umlaute ersetzen, nur A-Z 0-9 und Bindestrich
    $t = [string]$Text
    $map = @(@('ä', 'ae'), @('ö', 'oe'), @('ü', 'ue'), @('Ä', 'Ae'), @('Ö', 'Oe'), @('Ü', 'Ue'), @('ß', 'ss'))
    foreach ($m in $map) { $t = $t.Replace($m[0], $m[1]) }
    $t = $t -replace '[^A-Za-z0-9]+', '-'
    $t = $t -replace '-{2,}', '-'
    $t.Trim('-')
}
function Get-DUPrinterVendor([string]$Text) {
    foreach ($v in $script:DUPrnVendors) { if ($Text -match $v.Match) { return $v } }
    $null
}
function Get-DUPrinterNameSuggestion {
    # Vorschlag nach Schema Standort-Raum-Modell, z. B. EG-Empfang-M479
    param([string]$Location, [string]$Model, [string]$Driver)
    $m = if ($Model) { $Model } else { $Driver }
    $m = [string]$m -replace '(?i)\b(hp|hewlett[- ]packard|brother|kyocera|canon|ricoh|lexmark|xerox|konica minolta|konica|minolta|epson|color|colour|laserjet|pro|mfp|series|serie|pcl ?6|pcl ?5e?|pcl|ps|postscript|universal|class|driver|treiber|printer|drucker|v4|kx|ufr ?ii|xl)\b', ' '
    $tok = @(($m -split '[\s,;()/]+') | Where-Object { $_ -match '[A-Za-z0-9]' })
    $short = ConvertTo-DUSafeName (@($tok | Select-Object -First 2) -join '-')
    $loc = ConvertTo-DUSafeName $Location
    if (-not $loc) { $loc = 'STANDORT' }
    if (-not $short) { $short = 'Drucker' }
    $n = "$loc-$short"
    if ($n.Length -gt 30) { $n = $n.Substring(0, 30).Trim('-') }
    $n
}

$script:PrinterHealthBlock = {
    param([int]$JobHours)
    $o = [ordered]@{ Server = $env:COMPUTERNAME; Spooler = ''; SpoolerStart = ''; IsDC = $false; Restrict = $null; NoWarn = $null; UpdatePrompt = $null
                     LogEnabled = $null; LogFrom = $null; Usage = @(); Printers = @(); Drivers = @(); Ports = @() }
    try { $s = Get-Service Spooler -ErrorAction Stop; $o.Spooler = [string]$s.Status; $o.SpoolerStart = [string]$s.StartType } catch { $o.Spooler = 'unbekannt' }
    try { $o.IsDC = ([int](Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4) } catch { }
    $pp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
    try { $o.Restrict = (Get-ItemProperty $pp -Name RestrictDriverInstallationToAdministrators -ErrorAction Stop).RestrictDriverInstallationToAdministrators } catch { }
    try { $o.NoWarn = (Get-ItemProperty $pp -Name NoWarningNoElevationOnInstall -ErrorAction Stop).NoWarningNoElevationOnInstall } catch { }
    try { $o.UpdatePrompt = (Get-ItemProperty $pp -Name UpdatePromptSettings -ErrorAction Stop).UpdatePromptSettings } catch { }
    $ln = 'Microsoft-Windows-PrintService/Operational'
    try { $o.LogEnabled = [bool](Get-WinEvent -ListLog $ln -ErrorAction Stop).IsEnabled } catch { }
    if ($o.LogEnabled) {
        try { $o.LogFrom = @(Get-WinEvent -LogName $ln -Oldest -MaxEvents 1 -ErrorAction Stop)[0].TimeCreated } catch { }
        $use = @{}
        try {
            foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = $ln; Id = 307 } -MaxEvents 50000 -ErrorAction Stop)) {
                $pn = ''; try { $pn = [string]$e.Properties[4].Value } catch { }
                if (-not $pn) { continue }
                if (-not $use.ContainsKey($pn)) { $use[$pn] = [pscustomobject]@{ Printer = $pn; Last = $e.TimeCreated; Count = 0 } }
                $use[$pn].Count++
            }
        } catch { }
        $o.Usage = @($use.Values)
    }
    if ($o.Spooler -ne 'Running') { return [pscustomobject]$o }
    try {
        foreach ($p in @(Get-PrinterPort -ErrorAction Stop)) {
            $o.Ports += [pscustomobject]@{ Name = $p.Name; Host = [string]$p.PrinterHostAddress; Monitor = [string]$p.PortMonitor; Description = [string]$p.Description
                                           Snmp = $p.SNMPEnabled; Community = [string]$p.SNMPCommunity; Protocol = [string]$p.Protocol; PortNumber = $p.PortNumber }
        }
    } catch { }
    try {
        foreach ($d in @(Get-PrinterDriver -ErrorAction Stop)) {
            $ver = ''
            try { $v = [decimal][uint64]$d.DriverVersion; $parts = @(); foreach ($div in @([decimal]281474976710656, [decimal]4294967296, [decimal]65536, [decimal]1)) { $parts += [string][math]::Floor(($v / $div) % 65536) }; $ver = $parts -join '.' } catch { }
            $dd = $null; try { if ($d.DriverDate -and ([datetime]$d.DriverDate).Year -gt 1990) { $dd = [datetime]$d.DriverDate } } catch { }
            $pa = $null; try { $pa = [bool]$d.IsPackageAware } catch { }
            $o.Drivers += [pscustomobject]@{ Name = $d.Name; Manufacturer = [string]$d.Manufacturer; Version = $ver; Major = [int]$d.MajorVersion; Environment = [string]$d.PrinterEnvironment; PackageAware = $pa; Date = $dd }
        }
    } catch { }
    $cut = (Get-Date).AddHours(-$JobHours)
    try {
        foreach ($p in @(Get-Printer -ErrorAction Stop)) {
            $jobs = 0; $old = 0
            try { $jl = @(Get-PrintJob -PrinterName $p.Name -ErrorAction Stop); $jobs = $jl.Count; $old = @($jl | Where-Object { $_.SubmittedTime -and $_.SubmittedTime -lt $cut }).Count } catch { }
            $o.Printers += [pscustomobject]@{ Name = $p.Name; ShareName = [string]$p.ShareName; Shared = [bool]$p.Shared; Published = [bool]$p.Published; Driver = [string]$p.DriverName; Port = [string]$p.PortName
                                              Location = [string]$p.Location; Comment = [string]$p.Comment; Status = [string]$p.PrinterStatus; Type = [string]$p.Type; Jobs = $jobs; OldJobs = $old }
        }
    } catch { }
    [pscustomobject]$o
}

function Test-DUTcpPort {
    param([string]$IP, [int]$Port, [int]$TimeoutMs = 400)
    $c = New-Object System.Net.Sockets.TcpClient
    try { $a = $c.BeginConnect($IP, $Port, $null, $null); $ok = $a.AsyncWaitHandle.WaitOne($TimeoutMs, $false); if ($ok -and $c.Connected) { $c.EndConnect($a); return $true }; return $false }
    catch { return $false }
    finally { $c.Close() }
}
function Get-DUPrinterDeviceInfo {
    # SNMP (nur lesen, konfigurierte Community) und offene Dienste eines Netzwerkdruckers
    param([string]$IP, [hashtable]$Settings)
    $o = [ordered]@{ IP = $IP; Snmp = $false; Model = ''; Descr = ''; Serial = ''; Firmware = ''; Supplies = ''; Open = @() }
    if ($Settings.Snmp) {
        $d = $null; try { $d = Get-DUSnmpDevice -IP $IP -Community $Settings.Community -TimeoutMs 1000 } catch { }
        if ($d) {
            $o.Snmp = $true; $o.Model = [string]$d.Model; $o.Descr = [string]$d.SnmpDescr; $o.Serial = [string]$d.Serial; $o.Supplies = [string]$d.Supplies
            $fw = @{}; try { $fw = Get-DUSnmp -IP $IP -Community $Settings.Community -TimeoutMs 1000 -Oid '1.3.6.1.2.1.47.1.1.1.1.9.1', '1.3.6.1.2.1.47.1.1.1.1.10.1' } catch { }
            $f = [string]$fw['1.3.6.1.2.1.47.1.1.1.1.9.1']; if (-not $f) { $f = [string]$fw['1.3.6.1.2.1.47.1.1.1.1.10.1'] }
            if (-not $f -and $o.Descr -match '(?i)(?:FW|Firmware|Firm\.?|Version|Ver\.?)\s*[:=]?\s*([A-Za-z0-9][\w.\-]{2,})') { $f = $Matches[1] }
            $o.Firmware = $f.Trim()
        }
    }
    if ($Settings.PortCheck) { foreach ($pt in @(21, 23, 80, 443)) { if (Test-DUTcpPort -IP $IP -Port $pt) { $o.Open += $pt } } }
    [pscustomobject]$o
}

function Get-DUPrinterHealthData {
    param([string[]]$ComputerName, [hashtable]$Settings, [pscredential]$Credential)
    $out = @()
    foreach ($r in @(Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:PrinterHealthBlock -ArgumentList @([int]$Settings.JobHours) -Credential $Credential)) {
        if (-not $r.Ok) { $out += [pscustomobject]@{ Server = ($r.ComputerName -split '\.')[0].ToUpper(); Target = $r.ComputerName; Error = [string]$r.Error; Printers = @(); Drivers = @(); Ports = @(); Usage = @(); Devices = @() }; continue }
        $d = $r.Data
        $d | Add-Member -NotePropertyName Target -NotePropertyValue $r.ComputerName -Force
        $d | Add-Member -NotePropertyName Error -NotePropertyValue '' -Force
        $d.Server = ([string]$d.Server).ToUpper()
        $devs = @()
        $ips = @($d.Ports | Where-Object { $_.Host -match '^\d{1,3}(\.\d{1,3}){3}$' -or ($_.Host -and $_.Host -notmatch '\s') } | ForEach-Object Host | Sort-Object -Unique)
        foreach ($ip in $ips) { $devs += Get-DUPrinterDeviceInfo -IP $ip -Settings $Settings }
        $d | Add-Member -NotePropertyName Devices -NotePropertyValue $devs -Force
        $out += $d
    }
    $out
}

function Get-DUPrinterKev {
    # Einträge im CISA-KEV-Katalog zu Druckerprodukten eines Herstellers
    param([object[]]$Kev, [object]$Vendor)
    if (-not $Vendor -or -not $Kev) { return @() }
    @($Kev | Where-Object { [string]$_.vendorProject -match $Vendor.Kev -and ("$($_.product) $($_.vulnerabilityName)" -match $script:DUPrnKevProduct) } | Sort-Object dateAdded -Descending)
}

function Get-DUPrinterHealthFindings {
    <# Bewertet die Rohdaten (testbar). Ergebnis: Server, Objekt, Target, Id, Bereich, Pruefung, Ampel, Wert, Empfehlung, Fix, FixText, Haertung, Doku, Hersteller, HerstellerLink, Vorschlag #>
    param([Parameter(Mandatory)][object[]]$Data, [hashtable]$Settings, [object[]]$Kev, [datetime]$Now = (Get-Date))
    if (-not $Settings) { $Settings = Get-DUPrinterHealthSettings $null }
    $out = New-Object System.Collections.Generic.List[object]
    $fmt = { param($x) if ($x) { ([datetime]$x).ToString('dd.MM.yyyy HH:mm') } else { '-' } }
    $sysDrv = '(?i)Microsoft|Remote Desktop|OneNote|XPS|PDF|Fax|Send to'
    foreach ($s in $Data) {
        $srv = [string]$s.Server
        $F = { param($obj, $id, $area, $check, $amp, $val, $rec, $fix, $vendor, $sugg)
            $fx = $null; if ($fix) { $fx = $script:DUPrnFixes[$fix] }
            $hart = $false; if ($fx -and $fx.Hart) { $hart = $true }
            $ft = ''; if ($fx -and $hart) { $ft = 'ja (Härtung)' } elseif ($fx) { $ft = 'ja' }
            $doc = [string]$script:DUPrnDocs[$id]
            $vn = ''; $vl = ''
            if ($vendor) { $vn = [string]$vendor.Name; $vl = [string]$vendor.Download; if (-not $vl) { $vl = [string]$vendor.Security } }
            if (-not $doc) { $doc = $vl }
            $out.Add([pscustomobject]@{ Server = $srv; Objekt = [string]$obj; Target = [string]$s.Target; Id = $id; Bereich = $area; Pruefung = $check; Ampel = $amp; Wert = [string]$val; Empfehlung = [string]$rec
                                        Fix = [string]$fix; FixText = $ft; Haertung = $hart; Doku = $doc; Hersteller = $vn; HerstellerLink = $vl; Vorschlag = [string]$sugg }) }
        if ($s.Error) { & $F '(Server)' 'S00' 'Erreichbarkeit' 'Druckserver erreichbar (WinRM)' 'Gelb' $s.Error 'Server nicht erreichbar oder WinRM gesperrt: Prüfungen fehlen.' '' $null ''; continue }

        # ---------------- Server
        if ($s.IsDC -and $s.Spooler -eq 'Running') {
            $nShared = @($s.Printers | Where-Object { $_.Shared }).Count
            $fx = ''; if (-not $nShared) { $fx = 'SpoolerOffDc' }
            & $F '(Server)' 'S01' 'Server' 'Druckwarteschlange auf Domänencontroller' 'Rot' "Spooler läuft ($nShared freigegebene Drucker)" $(if ($nShared) { 'Drucker auf einen Mitgliedsserver umziehen, danach den Spooler auf dem DC deaktivieren (Angriffsweg PrintNightmare).' } else { 'Spooler auf dem DC deaktivieren (keine freigegebenen Drucker vorhanden).' }) $fx $null ''
        } elseif ($s.IsDC) { & $F '(Server)' 'S01' 'Server' 'Druckwarteschlange auf Domänencontroller' 'Grün' "Spooler: $($s.Spooler) ($($s.SpoolerStart))" '' '' $null '' }
        $pnpBad = @()
        if ($null -ne $s.Restrict -and [int]$s.Restrict -eq 0) { $pnpBad += 'RestrictDriverInstallationToAdministrators = 0 (Benutzer dürfen Treiber installieren)' }
        if ($null -ne $s.NoWarn -and [int]$s.NoWarn -eq 1) { $pnpBad += 'NoWarningNoElevationOnInstall = 1 (keine Warnung/Erhöhung)' }
        if ($pnpBad) { & $F '(Server)' 'S02' 'Server' 'Point and Print (Treiberinstallation)' 'Rot' ($pnpBad -join '; ') 'Treiberinstallation nur für Administratoren erlauben (KB5005652); Treiber vorab auf den Clients bereitstellen (paketfähig/Typ 4).' 'PnPRestrict' $null '' }
        else { & $F '(Server)' 'S02' 'Server' 'Point and Print (Treiberinstallation)' 'Grün' $(if ($null -eq $s.Restrict) { 'nicht gesetzt = Standard seit 08/2021: nur Administratoren' } else { "RestrictDriverInstallationToAdministrators = $($s.Restrict)" }) '' '' $null '' }
        if ($s.LogEnabled -eq $false) { & $F '(Server)' 'S03' 'Server' 'Druckprotokoll (Nutzung je Drucker)' 'Gelb' 'Microsoft-Windows-PrintService/Operational ist aus' 'Protokoll einschalten, sonst ist nicht feststellbar, welche Drucker noch benutzt werden.' 'PrintLogOn' $null '' }
        elseif ($s.LogEnabled) { & $F '(Server)' 'S03' 'Server' 'Druckprotokoll (Nutzung je Drucker)' 'Grün' "an, Daten seit $(& $fmt $s.LogFrom)" '' '' $null '' }
        $used = @($s.Printers | ForEach-Object { $_.Driver })
        $unused = @($s.Drivers | Where-Object { $used -notcontains $_.Name -and $_.Name -notmatch $sysDrv } | ForEach-Object { $_.Name } | Sort-Object -Unique)
        if ($unused) { & $F '(Server)' 'S04' 'Server' 'Nicht verwendete Treiber' 'Info' ($unused -join '; ') 'Ungenutzte Treiber entfernen: weniger Angriffsfläche und weniger Verwechslung.' 'DriverRemove' $null '' }
        if ($s.Printers) { & $F '(Server)' 'S05' 'Server' 'Windows-geschützter Druckmodus (Clients)' 'Info' 'Empfehlung für Windows 11 24H2+' 'Windows Protected Print Mode nutzt nur noch den eingebauten IPP-Treiber (Mopria) und schaltet Fremdtreiber ab - vorher prüfen, ob alle Drucker das unterstützen.' '' $null '' }

        # ---------------- Drucker
        $hostCount = @{}
        foreach ($p in @($s.Printers)) { $pt = @($s.Ports | Where-Object { $_.Name -eq $p.Port })[0]; if ($pt -and $pt.Host) { $k = ([string]$pt.Host).ToLower(); if (-not $hostCount.ContainsKey($k)) { $hostCount[$k] = @() }; $hostCount[$k] += $p.Name } }
        foreach ($p in @($s.Printers)) {
            if ($p.Name -in @($Settings.Exclude) -or "$srv\$($p.Name)" -in @($Settings.Exclude)) { continue }
            $drv = @($s.Drivers | Where-Object { $_.Name -eq $p.Driver })[0]
            if (-not $p.Shared -and ($p.Driver -match $sysDrv -or $p.Port -match '^(PORTPROMPT|nul|FILE|SHRFAX|TS\d+)')) { continue }   # lokale Systemdrucker überspringen
            $pt = @($s.Ports | Where-Object { $_.Name -eq $p.Port })[0]
            $ip = ''; if ($pt) { $ip = [string]$pt.Host }
            $dev = $null; if ($ip) { $dev = @($s.Devices | Where-Object { $_.IP -eq $ip })[0] }
            $vtext = "$($p.Driver) $(if ($drv) { $drv.Manufacturer }) $(if ($dev) { "$($dev.Model) $($dev.Descr)" })"
            $ven = Get-DUPrinterVendor $vtext
            $model = ''; if ($dev -and $dev.Model) { $model = $dev.Model }
            $sugg = Get-DUPrinterNameSuggestion -Location $p.Location -Model $model -Driver $p.Driver

            # P01 Benennung
            $iss = @()
            if ($p.Name -match '[^A-Za-z0-9\-_.]') { $iss += 'Name enthält Leerzeichen, Umlaute oder Sonderzeichen' }
            if ($p.Name.Length -gt [int]$Settings.NameMaxLen) { $iss += "Name länger als $($Settings.NameMaxLen) Zeichen" }
            if ($p.Name -match '(?i)\((Kopie|Copy|Umgeleitet|redirected)|\b(Kopie|Copy) \d') { $iss += 'Name ist eine Kopie/Umleitung' }
            if ($p.Name -eq $p.Driver) { $iss += 'Name = Treibername (Standort fehlt im Namen)' }
            if ($p.Shared -and $p.ShareName -match '[^A-Za-z0-9\-_.]') { $iss += "Freigabename '$($p.ShareName)' mit Leer-/Sonderzeichen (stört in Skripten und UNC-Pfaden)" }
            if ($p.Shared -and $p.ShareName -and $p.ShareName -ne $p.Name) { $iss += "Freigabename '$($p.ShareName)' weicht vom Druckernamen ab" }
            if ($iss) { & $F $p.Name 'P01' 'Benennung' 'Klare Benennung (Name/Freigabe)' 'Gelb' ($iss -join '; ') "Einheitliches Schema Standort-Raum-Modell ohne Leer-/Sonderzeichen, Freigabename = Druckername. Vorschlag: $sugg. Umbenennen ändert den UNC-Pfad - danach Zuweisungen (Menü Drucker > Druckerzuweisungen) anpassen." '' $ven $sugg }
            else { & $F $p.Name 'P01' 'Benennung' 'Klare Benennung (Name/Freigabe)' 'Grün' $p.Name '' '' $ven '' }
            # P02 Standort / Beschreibung
            if (-not $p.Location) { & $F $p.Name 'P02' 'Benennung' 'Standort und Beschreibung' 'Gelb' "Standort leer$(if (-not $p.Comment) { ', Kommentar leer' })" 'Standort eintragen (z. B. "EG/Empfang"): Benutzer finden den Drucker dann über die Verzeichnissuche nach Standort. Ändern unter Menü Drucker > Drucker verwalten.' '' $ven $sugg }
            elseif (-not $p.Comment) { & $F $p.Name 'P02' 'Benennung' 'Standort und Beschreibung' 'Info' "Standort: $($p.Location); Kommentar leer" 'Kommentar mit Modell/Funktion (z. B. "A4 Farbe, Duplex, Scan") hilft bei der Auswahl.' '' $ven '' }
            else { & $F $p.Name 'P02' 'Benennung' 'Standort und Beschreibung' 'Grün' "$($p.Location) - $($p.Comment)" '' '' $ven '' }
            # P03 Freigabe / AD
            if ($p.Shared -and -not $p.Published) { & $F $p.Name 'P03' 'Freigabe' 'Freigabe und AD-Veröffentlichung' 'Gelb' "freigegeben als \\$srv\$($p.ShareName), nicht im AD veröffentlicht" 'Im AD veröffentlichen, damit "Drucker hinzufügen" ihn im Verzeichnis findet (oder bewusst nur per GPO zuweisen).' 'Publish' $ven '' }
            elseif ($p.Shared) { & $F $p.Name 'P03' 'Freigabe' 'Freigabe und AD-Veröffentlichung' 'Grün' "\\$srv\$($p.ShareName), im AD veröffentlicht" '' '' $ven '' }
            else { & $F $p.Name 'P03' 'Freigabe' 'Freigabe und AD-Veröffentlichung' 'Info' 'nicht freigegeben (nur lokal auf dem Server)' 'Freigeben, wenn Clients darüber drucken sollen; sonst bewusst lokal lassen.' '' $ven '' }
            # P04 Nutzung
            if ($s.LogEnabled) {
                $u = @($s.Usage | Where-Object { $_.Printer -eq $p.Name })[0]
                $days = 0; if ($s.LogFrom) { $days = [int]($Now - [datetime]$s.LogFrom).TotalDays }
                if ($u) {
                    $ago = [int]($Now - [datetime]$u.Last).TotalDays
                    $amp = 'Info'; $rec = ''
                    if ($ago -ge [int]$Settings.UnusedDays) { $amp = 'Gelb'; $rec = "Seit $ago Tagen nicht genutzt: Entfernen oder Zuweisung prüfen." }
                    & $F $p.Name 'P04' 'Nutzung' 'Zuletzt genutzt' $amp "$(& $fmt $u.Last) ($($u.Count) Aufträge im Protokoll)" $rec '' $ven ''
                }
                elseif ($days -ge [int]$Settings.UnusedDays) { & $F $p.Name 'P04' 'Nutzung' 'Zuletzt genutzt' 'Gelb' "kein Auftrag seit $(& $fmt $s.LogFrom) ($days Tage)" 'Wird nicht benutzt: Drucker und Zuweisung entfernen (Menü Drucker), Einstellungen werden gesichert.' '' $ven '' }
                else { & $F $p.Name 'P04' 'Nutzung' 'Zuletzt genutzt' 'Info' "kein Auftrag seit Protokollbeginn $(& $fmt $s.LogFrom) (erst $days Tage Daten)" "Aussagekräftig ab $($Settings.UnusedDays) Tagen Protokoll." '' $ven '' }
            }
            else { & $F $p.Name 'P04' 'Nutzung' 'Zuletzt genutzt' 'Info' 'unbekannt (Druckprotokoll aus)' 'Druckprotokoll einschalten (Prüfpunkt S03).' 'PrintLogOn' $ven '' }
            # P05 Treiber
            if ($drv) {
                $di = @(); $amp = 'Grün'
                $di += "Typ $($drv.Major)"; if ($drv.Version) { $di += "Version $($drv.Version)" }; if ($drv.Date) { $di += "vom $(([datetime]$drv.Date).ToString('dd.MM.yyyy'))" }
                $rec = @()
                if ($drv.Major -eq 3 -and $drv.PackageAware -eq $false) { $amp = 'Gelb'; $rec += 'Typ-3-Treiber nicht paketfähig: Benutzer ohne Adminrechte können ihn nicht verbinden (KB5005652) - paketfähigen oder Typ-4-Treiber verwenden bzw. vorab verteilen (Install-DUPrinterDriver).' }
                if ($drv.Date -and ($Now - [datetime]$drv.Date).TotalDays -gt 365 * [int]$Settings.DriverAgeYears) { if ($amp -eq 'Grün') { $amp = 'Gelb' }; $rec += "Treiber älter als $($Settings.DriverAgeYears) Jahre: beim Hersteller nach aktuellem Treiber suchen." }
                $vt = ''; if ($ven -and $ven.Download) { $vt = " Herstellerseite: $($ven.Download)" }
                & $F $p.Name 'P05' 'Treiber' 'Treiber (Typ, paketfähig, Alter)' $amp "$($p.Driver): $($di -join ', ')" ((($rec -join ' ') + $vt).Trim()) '' $ven ''
            }
            # P06 Firmware / P09 Dienste / P11 Material (nur Netzwerkdrucker)
            if ($dev) {
                if ($dev.Snmp) {
                    $fw = if ($dev.Firmware) { $dev.Firmware } else { 'nicht per SNMP gemeldet' }
                    $lnk = ''; if ($ven -and $ven.Download) { $lnk = $ven.Download } elseif ($ven -and $ven.Security) { $lnk = $ven.Security }
                    & $F $p.Name 'P06' 'Firmware' 'Firmware-Stand' 'Info' "$(if ($dev.Model) { "$($dev.Model), " })Firmware $fw$(if ($dev.Serial) { ", SN $($dev.Serial)" })" "Mit der aktuellen Firmware beim Hersteller vergleichen und ggf. über die Weboberfläche des Druckers aktualisieren.$(if ($lnk) { " Download: $lnk" } else { ' Hersteller nicht erkannt: Supportseite des Herstellers aufrufen.' })" '' $ven ''
                } else { & $F $p.Name 'P06' 'Firmware' 'Firmware-Stand' 'Info' "SNMP antwortet nicht ($ip)" "SNMP v2c (nur lesen) am Drucker aktivieren bzw. Community in der Konfiguration (Network.SnmpCommunity) eintragen; sonst Firmware in der Weboberfläche ablesen.$(if ($ven -and $ven.Download) { " Download: $($ven.Download)" })" '' $ven '' }
                $op = @($dev.Open); $bad = @()
                if (23 -in $op) { $bad += 'Telnet (23) offen' }; if (21 -in $op) { $bad += 'FTP (21) offen' }
                if ((80 -in $op) -and -not (443 -in $op)) { $bad += 'Weboberfläche nur per HTTP (unverschlüsselt)' }
                $hint = 'Hinweis (nicht geprüft, nie ausprobiert): Standard-Administratorkennwort der Weboberfläche ändern, falls noch nicht geschehen.'
                $sec = ''; if ($ven -and $ven.Security) { $sec = " Sicherheitshinweise: $($ven.Security)" }
                if ($bad) { & $F $p.Name 'P09' 'Sicherheit' 'Netzwerkdienste am Drucker' 'Gelb' ($bad -join '; ') "Unsichere Dienste in der Weboberfläche abschalten, HTTPS erzwingen. $hint$sec" '' $ven '' }
                elseif ($op) { & $F $p.Name 'P09' 'Sicherheit' 'Netzwerkdienste am Drucker' 'Info' "offen: $($op -join ', ')" "$hint$sec" '' $ven '' }
                if ($dev.Snmp -and $Settings.Community -eq 'public') { & $F $p.Name 'P08' 'Anschluss' 'SNMP-Community' 'Info' "Drucker antwortet auf die Standard-Community 'public'" 'Eigene Community setzen bzw. SNMPv3 nutzen (Weboberfläche des Druckers) und in Network.SnmpCommunity eintragen.' '' $ven '' }
                foreach ($m in [regex]::Matches([string]$dev.Supplies, '([^;:]+):\s*(\d+)\s*%')) {
                    if ([int]$m.Groups[2].Value -le [int]$Settings.TonerWarn) { & $F $p.Name 'P11' 'Verbrauchsmaterial' 'Verbrauchsmaterial' 'Gelb' "$($m.Groups[1].Value.Trim()) $($m.Groups[2].Value) %" 'Nachbestellen.' '' $ven '' }
                }
            }
            # P07 Schwachstellen
            if ($ven) {
                $kv = @(Get-DUPrinterKev -Kev $Kev -Vendor $ven)
                $q = if ($model) { $model } else { "$($ven.Name) printer" }
                $nvd = 'https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&search_type=all&query=' + [uri]::EscapeDataString($q)
                if ($kv) { & $F $p.Name 'P07' 'Sicherheit' 'Bekannte ausgenutzte Lücken (CISA KEV)' 'Gelb' "$($kv.Count) KEV-Einträge für $($ven.Name)-Druckerprodukte, z. B. $((@($kv | Select-Object -First 3 | ForEach-Object { "$($_.cveID) ($($_.product))" })) -join ', ')" "Firmware auf den aktuellen Stand bringen und Sicherheitshinweise des Herstellers prüfen.$(if ($ven.Security) { " $($ven.Security)" }) Alle CVEs zum Modell: $nvd" '' $ven '' }
                elseif ($Kev) { & $F $p.Name 'P07' 'Sicherheit' 'Bekannte ausgenutzte Lücken (CISA KEV)' 'Grün' "keine KEV-Einträge für $($ven.Name)-Druckerprodukte" "Weitere (nicht aktiv ausgenutzte) Lücken: $nvd" '' $ven '' }
                else { & $F $p.Name 'P07' 'Sicherheit' 'Bekannte ausgenutzte Lücken (CISA KEV)' 'Info' 'KEV-Katalog nicht verfügbar (kein Internet/Proxy?)' "Lücken zum Modell: $nvd" '' $ven '' }
            }
            # P08 Anschluss
            if ($pt) {
                if ($pt.Monitor -match '(?i)WSD' -or $pt.Description -match '(?i)WSD' -or $pt.Name -match '^WSD') { & $F $p.Name 'P08' 'Anschluss' 'Anschlusstyp' 'Gelb' "WSD-Anschluss ($($pt.Name))" 'Standard-TCP/IP-Anschluss mit fester IP (bzw. DHCP-Reservierung) verwenden: WSD findet Drucker per Multicast und ist auf Servern unzuverlässig.' '' $ven '' }
                elseif ([string]$pt.Protocol -match '2|LPR') { & $F $p.Name 'P08' 'Anschluss' 'Anschlusstyp' 'Info' "LPR ($($pt.Host))" 'RAW (Port 9100) ist meist schneller und robuster als LPR.' '' $ven '' }
                elseif ($ip) { & $F $p.Name 'P08' 'Anschluss' 'Anschlusstyp' 'Grün' "TCP/IP $ip$(if ($pt.PortNumber) { ":$($pt.PortNumber)" })" '' '' $ven '' }
            }
            # P10 Status / Warteschlange
            $st = [string]$p.Status
            if ($st -and $st -notin 'Normal', '0', 'Idle', 'Printing') { & $F $p.Name 'P10' 'Betrieb' 'Status und Warteschlange' 'Gelb' "Status: $st, $($p.Jobs) Aufträge" 'Drucker prüfen (Papier, Fehler, offline).' $(if ([int]$p.OldJobs) { 'ClearOldJobs' } else { '' }) $ven '' }
            elseif ([int]$p.OldJobs) { & $F $p.Name 'P10' 'Betrieb' 'Status und Warteschlange' 'Gelb' "$($p.OldJobs) von $($p.Jobs) Aufträgen älter als $($Settings.JobHours) Std." 'Hängende Aufträge löschen.' 'ClearOldJobs' $ven '' }
            # P12 Doppelte Warteschlangen
            if ($ip -and @($hostCount[$ip.ToLower()]).Count -gt 1) { & $F $p.Name 'P12' 'Benennung' 'Doppelte Warteschlangen' 'Info' "Gleiches Gerät ($ip) auch als: $((@($hostCount[$ip.ToLower()] | Where-Object { $_ -ne $p.Name })) -join ', ')" 'Mehrere Warteschlangen für ein Gerät nur bewusst (z. B. Farbe/SW); sonst zusammenlegen.' '' $ven '' }
        }
    }
    $out
}

function Get-DUPrinterHealthCachePath([hashtable]$Config) { $WhatIfPreference = $false; $d = Join-Path (Get-DUVulnCacheDir $Config) 'PrinterHealth'; New-Item -ItemType Directory -Path $d -Force -WhatIf:$false | Out-Null; Join-Path $d 'letzte-pruefung.json' }

function Get-DUPrinterHealth {
    <#
    .SYNOPSIS  Druckerhygiene: Druckserver und Netzwerkdrucker prüfen (Benennung, AD, Nutzung, Treiber, Firmware, Schwachstellen, Point and Print, Anschlüsse). Mit Ampel und Herstellerlink.
    .PARAMETER ComputerName  Druckserver; ohne Angabe aus Printers.Servers bzw. dem AD (printQueue).
    .PARAMETER Cached        Letzte Prüfung anzeigen (ohne neue Abfrage).
    .EXAMPLE   Get-DUPrinterHealth | Format-Table Ampel, Objekt, Pruefung, Wert -AutoSize
    #>
    [CmdletBinding()] param([string[]]$ComputerName, [switch]$Cached, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential, [object[]]$Data, [object[]]$Kev)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath; $set = Get-DUPrinterHealthSettings $cfg; $cp = Get-DUPrinterHealthCachePath $cfg
    if ($Cached) {
        if (-not (Test-Path $cp)) { throw 'Noch keine Druckerprüfung vorhanden: Get-DUPrinterHealth ohne -Cached ausführen.' }
        $j = Get-Content $cp -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($f in @($j.Findings)) { $f | Add-Member -NotePropertyName Geprueft -NotePropertyValue ([datetime]$j.Created) -Force; $f }
        return
    }
    if (-not $Data) {
        if (-not $ComputerName) { Write-DULog 'Druckerprüfung: Druckserver werden gesucht (Konfiguration, AD, Server mit freigegebenen Druckern) …'; $ComputerName = @(Get-DUPrintServer -Config $cfg -Discover -Credential $Credential) }
        if (-not $ComputerName) { throw 'Kein Druckserver gefunden: Auf keinem Server im AD sind Drucker freigegeben. Druckserver mit -ComputerName angeben oder Printers.Servers in der Konfiguration setzen (z. B. @(''SERVER01'')).' }
        Write-DULog "Druckerprüfung: Druckserver $(@($ComputerName) -join ', ')" 
        Write-DULog "Druckerprüfung: $(@($ComputerName).Count) Druckserver …"
        $Data = @(Get-DUPrinterHealthData -ComputerName $ComputerName -Settings $set -Credential $Credential)
    }
    if (-not $Kev) { try { $kf = Update-DUVulnFeed -Config $cfg; $Kev = @((Get-Content $kf -Raw -Encoding UTF8 | ConvertFrom-Json).vulnerabilities) } catch { Write-DULog "KEV-Katalog nicht abrufbar: $($_.Exception.Message)" 'WARN' } }
    $find = @(Get-DUPrinterHealthFindings -Data $Data -Settings $set -Kev $Kev)
    $order = @{ Rot = 0; Gelb = 1; Info = 2; 'Grün' = 3 }
    $find = @($find | Sort-Object Server, @{ e = { if ($_.Objekt -eq '(Server)') { 0 } else { 1 } } }, Objekt, @{ e = { $order[$_.Ampel] } }, Id)
    try { [pscustomobject]@{ Created = (Get-Date).ToString('o'); Findings = $find } | ConvertTo-Json -Depth 4 | Set-Content -Path $cp -Encoding UTF8 } catch { Write-DULog "Druckerprüfung speichern: $($_.Exception.Message)" 'WARN' }
    Write-DULog ("Druckerprüfung: {0} Server, {1} Rot, {2} Gelb" -f @($Data).Count, @($find | Where-Object Ampel -eq 'Rot').Count, @($find | Where-Object Ampel -eq 'Gelb').Count)
    $find
}

# ------------------------------ Korrekturen ------------------------------
$script:PrinterFixBlock = {
    param([string]$Fix, [hashtable]$P)
    $res = [ordered]@{ Server = $env:COMPUTERNAME; Fix = $Fix; Before = [ordered]@{}; Steps = @() }
    $ln = 'Microsoft-Windows-PrintService/Operational'
    if ($Fix -eq 'Publish') {
        foreach ($n in @($P.Printers)) { $pr = Get-Printer -Name $n -ErrorAction Stop; $res.Before["PUB|$n"] = [bool]$pr.Published; if (-not $pr.Shared) { $res.Steps += "$n nicht freigegeben - übersprungen"; continue }; Set-Printer -Name $n -Published $true; $res.Steps += "$n im AD veröffentlicht" }
    }
    elseif ($Fix -eq 'PrintLogOn') {
        $res.Before['LOG|Enabled'] = [bool](Get-WinEvent -ListLog $ln).IsEnabled
        & wevtutil.exe sl $ln /e:true /ms:20971520 | Out-Null; if ($LASTEXITCODE) { throw "wevtutil Fehler $LASTEXITCODE" }
        $res.Steps += 'Druckprotokoll eingeschaltet (20 MB)'
    }
    elseif ($Fix -eq 'ClearOldJobs') {
        $cut = (Get-Date).AddHours(-[int]$P.JobHours); $jl = @()
        foreach ($n in @($P.Printers)) {
            foreach ($j in @(Get-PrintJob -PrinterName $n -ErrorAction SilentlyContinue | Where-Object { $_.SubmittedTime -and $_.SubmittedTime -lt $cut })) {
                $jl += "$n #$($j.Id) $($j.SubmittedTime) $($j.TotalPages) S."
                try { Remove-PrintJob -PrinterName $n -ID $j.Id -ErrorAction Stop } catch { $res.Steps += "$n #$($j.Id): $($_.Exception.Message)" }
            }
        }
        $res.Before['JOBS|Liste'] = ($jl -join '; ')
        $res.Steps += "$($jl.Count) Auftrag/Aufträge gelöscht"
    }
    elseif ($Fix -eq 'PnPRestrict') {
        $pp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
        if (-not (Test-Path $pp)) { New-Item -Path $pp -Force | Out-Null }
        foreach ($kv in @(@('RestrictDriverInstallationToAdministrators', 1), @('NoWarningNoElevationOnInstall', 0))) {
            $old = $null; try { $old = (Get-ItemProperty $pp -Name $kv[0] -ErrorAction Stop).($kv[0]) } catch { }
            if ($kv[0] -eq 'NoWarningNoElevationOnInstall' -and $null -eq $old) { continue }
            $res.Before["$pp|$($kv[0])"] = $old
            New-ItemProperty -Path $pp -Name $kv[0] -Value $kv[1] -PropertyType DWord -Force | Out-Null; $res.Steps += "$($kv[0]) = $($kv[1])"
        }
    }
    elseif ($Fix -eq 'DriverRemove') {
        $used = @(Get-Printer | ForEach-Object DriverName)
        foreach ($n in @($P.Drivers)) {
            if ($used -contains $n) { $res.Steps += "$n wird verwendet - übersprungen"; continue }
            $d = @(Get-PrinterDriver -Name $n -ErrorAction SilentlyContinue)
            foreach ($x in $d) { $res.Before["DRV|$n|$($x.PrinterEnvironment)"] = [string]$x.InfPath; try { Remove-PrinterDriver -Name $n -PrinterEnvironment $x.PrinterEnvironment -ErrorAction Stop; $res.Steps += "Treiber $n ($($x.PrinterEnvironment)) entfernt" } catch { $res.Steps += "Treiber $n : $($_.Exception.Message)" } }
        }
    }
    elseif ($Fix -eq 'SpoolerOffDc') {
        if ([int](Get-CimInstance Win32_ComputerSystem).DomainRole -lt 4) { throw 'Kein Domänencontroller - abgebrochen.' }
        if (@(Get-Printer -ErrorAction SilentlyContinue | Where-Object { $_.Shared }).Count) { throw 'Auf dem DC sind Drucker freigegeben - erst umziehen, dann Spooler deaktivieren.' }
        $sv = Get-Service Spooler; $res.Before['SPOOL|StartType'] = [string]$sv.StartType
        Stop-Service Spooler -Force; Set-Service Spooler -StartupType Disabled; $res.Steps += 'Spooler beendet und deaktiviert'
    }
    else { throw "Unbekannte Korrektur $Fix" }
    if (-not $res.Steps) { $res.Steps += 'nichts zu tun (bereits erledigt)' }
    [pscustomobject]$res
}

function Get-DUPrinterHealthFixPlan {
    # Vorschau-Text einer Korrektur (testbar)
    param([Parameter(Mandatory)][string]$Fix, [string[]]$Objects, [hashtable]$Settings)
    if (-not $Settings) { $Settings = Get-DUPrinterHealthSettings $null }
    $fx = $script:DUPrnFixes[$Fix]; if (-not $fx) { return $null }
    $lines = @(($fx.Text -replace '\{1\}', [string]$Settings.JobHours))
    if ($fx.Hart) { $lines += 'Härtung (optional): nur wenn auf dem DC wirklich nicht gedruckt wird.' }
    if ($Objects) { $lines += "Betroffen ($(@($Objects).Count)): $((@($Objects | Select-Object -First 25)) -join ', ')$(if (@($Objects).Count -gt 25) { ' …' })" }
    $lines
}

function Invoke-DUPrinterHealthFix {
    <#
    .SYNOPSIS  Korrektur zu einem Prüfpunkt der letzten Druckerprüfung (Vorschau mit -WhatIf, vorher Sicherung).
    .PARAMETER Id      Prüfpunkt, z. B. P03 (AD-Veröffentlichung), S03 (Druckprotokoll), P10 (alte Aufträge), S02, S04, S01.
    .PARAMETER Target  Nur diese Objekte: 'SERVER\Drucker' oder 'SERVER' (sonst alle mit diesem Befund).
    .EXAMPLE   Invoke-DUPrinterHealthFix -Id P03 -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$Id, [string[]]$Target, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath; $set = Get-DUPrinterHealthSettings $cfg
    $tg = @($Target | Where-Object { $_ } | ForEach-Object { $_.ToUpper() })
    $f = @(Get-DUPrinterHealth -Cached -Config $cfg | Where-Object { $_.Id -eq $Id -and $_.Fix -and (-not $tg -or "$($_.Server)\$($_.Objekt)".ToUpper() -in $tg -or ([string]$_.Server).ToUpper() -in $tg) })
    if (-not $f) { throw "Für Prüfpunkt '$Id' gibt es in der letzten Druckerprüfung keine Korrektur." }
    $fix = [string]$f[0].Fix
    if ($f[0].Geprueft -and ((Get-Date) - [datetime]$f[0].Geprueft).TotalHours -gt 24) { Write-Warning "Die letzte Druckerprüfung ist älter als 24 Stunden ($($f[0].Geprueft)). Besser vorher neu prüfen." }
    $objs = @($f | ForEach-Object { if ($_.Objekt -eq '(Server)') { $_.Server } else { "$($_.Server)\$($_.Objekt)" } } | Sort-Object -Unique)
    $plan = @(Get-DUPrinterHealthFixPlan -Fix $fix -Objects $objs -Settings $set)
    if (-not $PSCmdlet.ShouldProcess((($plan -join "`n") + "`n"), "$($f[0].Pruefung) korrigieren", 'Drucker-Korrektur')) { return }
    $res = [ordered]@{ Id = $Id; Fix = $fix; Steps = @(); Errors = @(); Backup = $null }
    $all = @()
    foreach ($g in @($f | Group-Object Server)) {
        $t = [string]$g.Group[0].Target; if (-not $t) { $t = $g.Name }
        $pr = @($g.Group | Where-Object { $_.Objekt -ne '(Server)' } | ForEach-Object Objekt | Sort-Object -Unique)
        $dr = @(); if ($fix -eq 'DriverRemove') { $dr = @(($g.Group[0].Wert -split '\s*;\s*') | Where-Object { $_ }) }
        $o = @(Invoke-DUOnTargets -ComputerName $t -ScriptBlock $script:PrinterFixBlock -ArgumentList @($fix, @{ Printers = $pr; Drivers = $dr; JobHours = [int]$set.JobHours }) -Credential $Credential)[0]
        if ($o.Ok) { $all += $o.Data; $res.Steps += "$($g.Name): $(@($o.Data.Steps) -join ', ')"; Write-DULog "$($g.Name) : Drucker-Korrektur $fix | $(@($o.Data.Steps) -join ', ')" 'OK' }
        else { $res.Errors += "$($g.Name): $($o.Error)"; Write-DULog "$($g.Name) : Drucker-Korrektur $fix | FEHLER: $($o.Error)" 'ERROR' }
    }
    if ($all) { $res.Backup = Save-DUAdSnapshot -Name "Drucker_$fix" -Object $all -Config $cfg }
    [pscustomobject]$res
}

$script:PrinterRestoreBlock = {
    param([object]$Before)
    $steps = @()
    foreach ($p in @($Before.PSObject.Properties)) {
        $k = [string]$p.Name; $v = $p.Value; $parts = $k.Split('|')
        if ($parts[0] -like 'HKLM:*') { if ($null -eq $v) { Remove-ItemProperty -Path $parts[0] -Name $parts[1] -ErrorAction SilentlyContinue; $steps += "$($parts[1]) entfernt" } else { Set-ItemProperty -Path $parts[0] -Name $parts[1] -Value $v; $steps += "$($parts[1]) = $v" } }
        elseif ($parts[0] -eq 'PUB') { Set-Printer -Name $parts[1] -Published ([string]$v -eq 'True'); $steps += "$($parts[1]) Veröffentlichung = $v" }
        elseif ($parts[0] -eq 'LOG') { if ([string]$v -ne 'True') { & wevtutil.exe sl 'Microsoft-Windows-PrintService/Operational' /e:false | Out-Null; $steps += 'Druckprotokoll wieder aus' } }
        elseif ($parts[0] -eq 'SPOOL') { Set-Service Spooler -StartupType $v; if ($v -ne 'Disabled') { Start-Service Spooler }; $steps += "Spooler Starttyp = $v" }
        elseif ($parts[0] -eq 'DRV') { $steps += "Treiber $($parts[1]) bitte neu installieren (Install-DUPrinterDriver, INF: $v)" }
        elseif ($parts[0] -eq 'JOBS') { $steps += 'gelöschte Druckaufträge sind nicht wiederherstellbar' }
    }
    if (-not $steps) { $steps = @('nichts zurückzusetzen') }
    $steps
}

function Restore-DUPrinterHealthFix {
    <#
    .SYNOPSIS  Macht eine Drucker-Korrektur rückgängig (Sicherung Cache\AdBackup\<Zeit>\Drucker_<Korrektur>.json).
    .EXAMPLE   Restore-DUPrinterHealthFix -Path 'C:\DomainUpdate\Cache\AdBackup\20261213_101500\Drucker_Publish.json' -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$Path, [pscredential]$Credential)
    foreach ($e in @(Read-DUJsonArray -Path $Path)) {
        if (-not $PSCmdlet.ShouldProcess($e.Server, "Korrektur $($e.Fix) rückgängig machen")) { continue }
        $o = @(Invoke-DUOnTargets -ComputerName $e.Server -ScriptBlock $script:PrinterRestoreBlock -ArgumentList @(, $e.Before) -Credential $Credential)[0]
        if ($o.Ok) { Write-DULog "$($e.Server) : Rückgängig $($e.Fix) | $(@($o.Data) -join ', ')" 'OK' } else { Write-DULog "$($e.Server) : Rückgängig $($e.Fix) | FEHLER: $($o.Error)" 'ERROR' }
        [pscustomobject]@{ Computer = $e.Server; Fix = $e.Fix; Ok = $o.Ok; Steps = @($o.Data); Error = $o.Error }
    }
}

function Export-DUPrinterHealthReport {
    <#
    .SYNOPSIS  Bericht der Druckerprüfung (HTML/PDF/CSV) je Druckserver und Drucker mit Ampel, Empfehlung, Microsoft- und Herstellerlink.
    .EXAMPLE   Export-DUPrinterHealthReport -Cached -Format Html,Pdf -Open
    #>
    [CmdletBinding()]
    param([string[]]$ComputerName, [ValidateSet('Html', 'Pdf', 'Csv')][string[]]$Format = @('Html', 'Csv'), [string]$Path, [switch]$Open, [switch]$Cached, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $ga = @{ Config = $cfg }; if ($ComputerName) { $ga.ComputerName = $ComputerName }; if ($Cached) { $ga.Cached = $true } elseif ($Credential) { $ga.Credential = $Credential }
    $find = @(Get-DUPrinterHealth @ga)
    if (-not $Path) { $Path = Join-Path $cfg.Reporting.OutputPath ("Drucker-Pruefung_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmm')) }
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    $files = @()
    if ('Csv' -in $Format) { $f1 = Join-Path $Path 'Drucker-Pruefung.csv'; $find | Select-Object Server, Objekt, Id, Ampel, Bereich, Pruefung, Wert, Empfehlung, Vorschlag, FixText, Doku, Hersteller, HerstellerLink | Export-Csv -Path $f1 -Delimiter ';' -NoTypeInformation -Encoding UTF8; $files += $f1 }
    if ('Html' -in $Format -or 'Pdf' -in $Format) {
        $enc = { param($t) [Net.WebUtility]::HtmlEncode([string]$t) }
        $col = @{ Rot = '#EF9A9A'; Gelb = '#FFE082'; 'Grün' = '#A5D6A7'; Info = '#E3F2FD' }
        $sum = foreach ($g in @($find | Group-Object { "$($_.Server)\$($_.Objekt)" })) {
            $r = @($g.Group | Where-Object Ampel -eq 'Rot').Count; $y = @($g.Group | Where-Object Ampel -eq 'Gelb').Count
            $a = 'Grün'; if ($r) { $a = 'Rot' } elseif ($y) { $a = 'Gelb' }
            "<tr><td style='background:$($col[$a]);font-weight:600'>$a</td><td><a href='#$(& $enc $g.Name)'>$(& $enc $g.Name)</a></td><td>$r</td><td>$y</td></tr>" }
        $sec = foreach ($g in @($find | Group-Object { "$($_.Server)\$($_.Objekt)" })) {
            $rows = foreach ($x in $g.Group) {
                $l = @(); if ($x.Doku) { $l += "<a href='$(& $enc $x.Doku)'>Anleitung</a>" }; if ($x.HerstellerLink -and $x.HerstellerLink -ne $x.Doku) { $l += "<a href='$(& $enc $x.HerstellerLink)'>$(& $enc $x.Hersteller)</a>" }
                "<tr><td style='background:$($col[$x.Ampel]);font-weight:600'>$($x.Ampel)</td><td>$(& $enc $x.Pruefung)<br><span class='m'>$($x.Id)</span></td><td>$(& $enc $x.Wert)</td><td>$(& $enc $x.Empfehlung)</td><td>$(if ($x.FixText) { "Tool: $(& $enc $x.FixText)<br>" })$($l -join ' | ')</td></tr>" }
            "<h2 id='$(& $enc $g.Name)'>$(& $enc $g.Name)</h2><table><tr><th>Ampel</th><th>Prüfung</th><th>Ergebnis</th><th>Empfehlung</th><th>Korrektur / Links</th></tr>$($rows -join '')</table>" }
        $html = @"
<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>Drucker-Prüfung</title><style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222;font-size:13px}h1{color:#1f4e79}h2{background:#1f4e79;color:#fff;padding:6px 10px;margin-top:28px}
table{border-collapse:collapse;margin:6px 0 12px;width:100%}td,th{border:1px solid #ccc;padding:4px 7px;text-align:left;vertical-align:top}th{background:#eef3f8}.m{color:#777;font-size:11px}
@media print{body{margin:0;font-size:10px}table{font-size:9px}tr{page-break-inside:avoid}td{print-color-adjust:exact;-webkit-print-color-adjust:exact}}@page{size:A4 landscape;margin:10mm}
</style></head><body><h1>Druckerhygiene</h1><p class="m">Erstellt $(Get-Date -Format 'dd.MM.yyyy HH:mm') mit DomainUpdate - Domäne $(& $enc $env:USERDNSDOMAIN)</p>
<table style="width:auto"><tr><th>Ampel</th><th>Server\Drucker</th><th>Rot</th><th>Gelb</th></tr>$($sum -join '')</table>
$($sec -join "`n")
<p class="m">Korrekturen im Menü Drucker bzw. mit Drucker\Drucker-Korrektur.cmd (immer Vorschau, Rückfrage, Sicherung unter Cache\AdBackup; rückgängig mit Restore-DUPrinterHealthFix). Standard-Zugangsdaten werden nie ausprobiert, nur als Hinweis genannt.</p>
</body></html>
"@
        $hf = Join-Path $Path 'Drucker-Pruefung.html'
        [IO.File]::WriteAllText($hf, $html, (New-Object Text.UTF8Encoding($true)))
        if ('Html' -in $Format) { $files += $hf }
        if ('Pdf' -in $Format) { try { $files += (ConvertTo-DUPdf -HtmlPath $hf -PdfPath (Join-Path $Path 'Drucker-Pruefung.pdf')).FullName } catch { Write-DULog "PDF: $($_.Exception.Message)" 'WARN' } }
    }
    if ($Open) { $h = @($files | Where-Object { $_ -like '*.html' })[0]; if ($h) { Start-Process $h } }
    Get-Item -LiteralPath $Path
}
