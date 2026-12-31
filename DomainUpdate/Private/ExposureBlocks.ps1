<#
    Angriffsprüfung (Zugriffe aus dem Internet) und Prüfung der Anmeldedaten des DHCP-Servers für das DNS: Prüfblöcke und Bewertung. Nur lesen.
    Erzeugt aus WinDomain Toolkit Plus (build/toolkit-teile.py), Änderungen bitte dort. Aufruf und Ausgabe stehen in Exposure.ps1.
#>

$script:DUOriginBlock = @'
{
    param([string]$Cmd, $At, [string]$Name, [string[]]$Proof)
    $makers = @{ 'Ninite' = '(?:^|, )(?:CN|O)="?Secure By Design,? Inc\.?"?(?:,|$)' }
    $pc = if ($env:COMPUTERNAME) { $env:COMPUTERNAME.ToUpperInvariant() } else { [Environment]::MachineName.ToUpperInvariant() }
    $utc = ([datetime]$At).ToUniversalTime()
    $key = @($pc, [string][long][math]::Floor(($utc - (New-Object DateTime 1970, 1, 1, 0, 0, 0, ([DateTimeKind]::Utc))).TotalSeconds), ($Name -replace '\s+', ' '), ($Cmd -replace '\s+', ' ')) -join "`t"
    foreach ($l in $Proof) { $i = ([string]$l).IndexOf("`t"); if ($i -gt 0 -and $l.Substring($i + 1) -eq $key) { return @{ n = $l.Substring(0, $i); l = $l } } }
    try {
        $c = $Cmd.Trim()
        foreach ($v in 'SystemRoot', 'windir', 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramData') { $w = [Environment]::GetEnvironmentVariable($v); if ($w) { $c = $c -ireplace [regex]::Escape("%$v%"), $w.Replace('$', '$$') } }
        if ($c -match '^"([^"]+)"') { $p = $Matches[1] } elseif ($c -match '^(.+?\.exe)(?=\s|$)') {
            $p = $Matches[1]
            # ohne Anfuehrungszeichen startet Windows bei Leerzeichen zuerst einen kuerzeren Pfad, falls es ihn gibt
            for ($i = $p.IndexOf(' '); $i -gt 0; $i = $p.IndexOf(' ', $i + 1)) { $q = $p.Substring(0, $i); if ([IO.File]::Exists($q) -or [IO.File]::Exists("$q.exe")) { return } }
        } else { return }
        # nur Dateien auf einem Laufwerk dieses Computers, keine Freigaben, Umwege oder Datenstroeme
        if ($p -notmatch '^[A-Za-z]:\\[^:%*?"<>|/]+\.exe$' -or $p -match '\\\.{1,2}\\') { return }
        $f = Get-Item -LiteralPath $p -Force -ErrorAction Stop
        if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
        $safe = $false; foreach ($r in $env:ProgramFiles, ${env:ProgramFiles(x86)}) { if ($r -and $p.StartsWith("$r\", [StringComparison]::OrdinalIgnoreCase)) { $safe = $true } }
        # ausserhalb der Programmordner: Die Datei muss schon beim Anlegen des Dienstes da gewesen sein, nicht erst nachtraeglich hingelegt
        if (-not $safe -and $f.CreationTimeUtc -gt $utc.AddSeconds(60)) { return }
        $sig = { param($x) $s = Get-AuthenticodeSignature -LiteralPath $x -ErrorAction Stop; if ([string]$s.Status -eq 'Valid' -and $s.SignerCertificate) { [string]$s.SignerCertificate.Subject } }
        $who = & $sig $p; if (-not $who) { return }
        foreach ($m in $makers.Keys) {
            if ($who -notmatch $makers[$m]) { continue }
            # fremde Bibliothek daneben: Das signierte Programm koennte sie laden
            if (-not $safe) { foreach ($d in @(Get-ChildItem -LiteralPath (Split-Path $p -Parent) -Force -File -ErrorAction Stop | Where-Object { $_.Extension -in '.dll', '.local' })) { if (-not (& $sig $d.FullName)) { return } } }
            $n = if ((Split-Path $p -Leaf) -eq 'NiniteAgent.exe') { 'Ninite Agent' } else { $m }
            return @{ n = $n; l = "$n`t$key" }
        }
    } catch { }
}
'@

$script:DUThreatBlock = @'
param([object[]]$Events)
$map = @{ det = 'Detection ID', 2; name = 'Threat Name', 7; path = 'Path', 21; aid = 'Action ID', 29; ec = 'Error Code', 32; add = 'Additional Actions ID', 36 }
$zero = '^(0x)?0+$'; $groups = [ordered]@{}
foreach ($e in @($Events | Sort-Object TimeCreated, RecordId)) {
    # Datenfelder nach Namen; die Stelle gilt nur, wenn das Ereignis keine Namen liefert
    $x = $null; try { $x = [xml]$e.ToXml() } catch { }
    $d = @{}; if ($x) { foreach ($n in @($x.GetElementsByTagName('Data'))) { $d[$n.GetAttribute('Name')] = [string]$n.InnerText } }
    $f = @{ e = $e; id = [int]$e.Id; t = $e.TimeCreated }
    foreach ($k in $map.Keys) { $v = if ($x) { [string]$d[$map[$k][0]] } elseif ($e.Properties.Count -gt $map[$k][1]) { [string]$e.Properties[$map[$k][1]].Value } else { '' }; $f[$k] = $(if ($v.Trim() -eq '-') { '' } else { $v.Trim() }) }
    if (-not $groups.Contains($f.name)) { $groups[$f.name] = New-Object System.Collections.Generic.List[object] }
    $groups[$f.name].Add($f)
}
$items = @(foreach ($g in $groups.Keys) {
    $det = @{}; $fixed = @{}; $back = $false; $i = 0; $finds = 0; $last = ''; $list = $groups[$g]
    foreach ($f in $list) {
        $i++
        $paths = @($f.path -split ';\s*(?=[a-z]+:_)' | ForEach-Object { ($_ -replace '^(file|containerfile):_', '').Trim() } | Where-Object { $_ } | Select-Object -Unique)
        if ($paths.Count) { $last = $paths[0] }
        $st = 'open'
        if ($f.id -in 1118, 1119) { $st = 'failed' }
        elseif ($f.id -eq 1117 -and $f.aid -in '1', '2', '3' -and -not ($f.ec -and $f.ec -notmatch $zero) -and -not ($f.add -and $f.add -notmatch $zero)) { $st = 'clean' }
        elseif ($f.id -eq 1009) { $st = 'restored' }
        $key = $f.det; if (-not $key -or $f.id -eq 1009) { $key = "$($f.id)|$($paths -join '|')" }
        if (-not $det.ContainsKey($key)) { $det[$key] = @{ st = 'open'; n = 0; paths = @(); find = $false } }
        $o = $det[$key]; $o.st = $st; $o.n = $i; $o.paths = @(@($o.paths) + $paths | Select-Object -Unique)
        if ($f.id -in 1006, 1015, 1116) {
            $o.find = $true
            foreach ($p in $paths) { if ($fixed.ContainsKey($p) -and ($f.t - $fixed[$p].t).TotalSeconds -ge 60) { $back = $true } }
        }
        if ($st -eq 'clean') { foreach ($p in $paths) { $fixed[$p] = @{ t = $f.t; n = $i } } }
    }
    # derselbe Pfad unter einer anderen Fundnummer spaeter belegt bereinigt
    foreach ($o in @($det.Values)) { if ($o.st -ne 'clean' -and $o.paths.Count -and -not @($o.paths | Where-Object { -not $fixed.ContainsKey($_) -or $fixed[$_].n -le $o.n }).Count) { $o.st = 'clean' } }
    $finds = [math]::Max(1, @($det.Values | Where-Object { $_.find }).Count)
    @{ Name = $(if ($g) { $g } else { 'ohne Namen' }); Clean = (-not $back -and -not @($det.Values | Where-Object { $_.st -ne 'clean' }).Count); Back = $back; Failed = [bool]@($det.Values | Where-Object { $_.st -in 'failed', 'restored' }).Count
       Finds = $finds; Last = $list[$list.Count - 1].t; Path = $last; Events = @($list | ForEach-Object { $_.e }) }
})
$good = @($items | Where-Object { $_.Clean }); $n = 0; foreach ($y in $good) { $n += $y.Finds }
@{ Items = $items; Clean = @($good | ForEach-Object { $_.Events }); Bad = @($items | Where-Object { -not $_.Clean } | ForEach-Object { $_.Events }); CleanFinds = $n
   Names = @($good | ForEach-Object { $_.Name }); Path = $(if ($good.Count) { [string]$good[$good.Count - 1].Path } else { '' }) }
'@

$script:DUIntrusionBlock = @'
param([int]$Days = 30, [string]$Known = '', [bool]$Show = $false, [string]$Origin = '', [string[]]$Proof = @(), [string]$Threat = '')   # Threat: Virenfunde nach Bereinigung trennen (ThreatBlock); Show: Fortschritt im Fenster anzeigen; Known: eigene oeffentliche Adressen (IPv4, auch a.b.c.d/n) mit Komma; Origin, Proof: Herkunft pruefen (OriginBlock)
$rows = New-Object System.Collections.Generic.List[object]
# Im Hintergrund mit niedriger Priorität, damit niemand am Computer etwas davon merkt
$self = [Diagnostics.Process]::GetCurrentProcess(); $prio = $self.PriorityClass; if (-not $Show) { try { $self.PriorityClass = 'BelowNormal' } catch { } }
$name = if ($env:COMPUTERNAME) { $env:COMPUTERNAME.ToUpperInvariant() } else { [Environment]::MachineName.ToUpperInvariant() }
$row = { param([string]$id, [string]$light, [string]$area, [string]$what, [string]$detail, [string]$todo)
    $rows.Add([pscustomobject]@{ Id = $id; Ampel = $light; Bereich = $area; Fund = $what; Details = (($detail -replace '\s+', ' ').Trim()); Empfehlung = $todo }) }
$gone = { param([string]$area, $err) & $row 'E90' 'Info' 'Nicht gelesen' $area ([string]$err) '' }
$when = { param($d) if ($d) { ([datetime]$d).ToString('dd.MM.yyyy HH:mm:ss') } else { '' } }
$prop = { param($e, [int]$i) if ($e.Properties.Count -gt $i) { ([string]$e.Properties[$i].Value).Trim() } else { '' } }
$clean = { param($a) ([string]$a).Trim() -replace '^::ffff:', '' -replace '%\d+$', '' }
$num = { param([string]$a) $b = [Net.IPAddress]::Parse($a).GetAddressBytes(); [long]$b[0] * 16777216 + [long]$b[1] * 65536 + [long]$b[2] * 256 + $b[3] }
$mine4 = @(foreach ($k in $Known.Split(',')) { if ($k.Trim() -match '^(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?$') { $size = [long][math]::Pow(2, 32 - $(if ($Matches[2]) { [int]$Matches[2] } else { 32 })); @{ n = [long][math]::Floor((& $num $Matches[1]) / $size); s = $size } } })
# Öffentliche Adresse: 4 = IPv4 aus dem Internet, 6 = IPv6 (auch eigene Geräte haben öffentliche IPv6-Adressen), 0 = intern oder keine Adresse
$own4 = @(); try { $own4 = @([Net.Dns]::GetHostAddresses([Net.Dns]::GetHostName()) | ForEach-Object { $_.ToString() }) } catch { }
$pub = { param($a)
    $a = & $clean $a; $ip = $null
    if ($a -notmatch '[.:]' -or -not [Net.IPAddress]::TryParse($a, [ref]$ip) -or $own4 -contains $ip.ToString()) { return 0 }
    $b = $ip.GetAddressBytes()
    if ($b.Count -eq 16) { if (($b[0] -band 0xE0) -eq 0x20) { return 6 }; return 0 }
    if ($b[0] -in 0, 10, 127 -or $b[0] -ge 224 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127)) { return 0 }
    if ($mine4.Count) { $v = & $num $ip.ToString(); foreach ($k in $mine4) { if ([long][math]::Floor($v / $k.s) -eq $k.n) { return 0 } } }
    4 }
$since = (Get-Date).AddDays(-$Days)
$ev = { param([hashtable]$f, [int]$max, [string]$area)
    try { @(Get-WinEvent -FilterHashtable $f -MaxEvents $max -ErrorAction Stop | Where-Object { $_.TimeCreated }) }
    catch { if ($area -and [string]$_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { & $gone $area $_.Exception.Message } } }
$oldest = { param([string]$log) try { (Get-WinEvent -LogName $log -Oldest -MaxEvents 1 -ErrorAction Stop).TimeCreated } catch { $null } }

$step = { param([string]$t) if ($Show) { Write-Host "  $(Get-Date -Format 'HH:mm:ss')  $t" } }
$weak = @()   # Gruende, warum "nichts gefunden" keine Entwarnung ist

# 1. Gelungene Anmeldungen von außen
& $step 'Gelungene Anmeldungen (das kann einige Minuten dauern)'
$types = @{ '3' = 'Netzwerk'; '7' = 'Entsperren'; '8' = 'Netzwerk, Kennwort im Klartext'; '10' = 'Remotedesktop' }
$ok = @{}; $ok6 = @{}; $firstOk = $null
$hit = { param([string]$ip, [string]$user, [string]$how, $t, [string]$light)
    $k = "$ip|$user|$how"; $tab = if ((& $pub $ip) -eq 6) { $ok6 } else { $ok }
    if (-not $tab.ContainsKey($k)) { $tab[$k] = @{ n = 0; f = $t; t = $t; l = $light } }
    $o = $tab[$k]; $o.n++; if ($t -lt $o.f) { $o.f = $t }; if ($t -gt $o.t) { $o.t = $t } }
$iso = $since.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.000'Z'", [Globalization.CultureInfo]::InvariantCulture)
# Kerberos geht von außen nicht: Netzwerkanmeldungen nur mit NTLM, sonst wären es auf einem Domänencontroller zu viele
$xp = "*[System[(EventID=4624) and TimeCreated[@SystemTime>'$iso']] and EventData[Data[@Name='LogonType']='10' or Data[@Name='LogonType']='7' or Data[@Name='LogonType']='8' or (Data[@Name='LogonType']='3' and Data[@Name='AuthenticationPackageName']='NTLM')]]"
$read = 0; $sec = $true; $cap = 20000; $lastSeen = $null
try {
    Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents $cap -ErrorAction Stop | Where-Object { $_.TimeCreated } | ForEach-Object {
        $read++; $lastSeen = $_.TimeCreated; $ip = & $clean (& $prop $_ 18)
        # S-1-5-7 = anonyme Verbindung ohne Konto
        if ((& $pub $ip) -and (& $prop $_ 4) -ne 'S-1-5-7') { $lt = & $prop $_ 8; & $hit $ip "$(& $prop $_ 6)\$(& $prop $_ 5)" $(if ($types[$lt]) { $types[$lt] } else { "Typ $lt" }) $_.TimeCreated 'Rot' }
    }
} catch { if ([string]$_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { $sec = $false; & $gone 'Sicherheitsprotokoll' $_.Exception.Message } }
$rdpLog = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; $conLog = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'
$inside = @{}
foreach ($e in @(& $ev @{ LogName = $rdpLog; Id = 21, 25; StartTime = $since } 5000 'Remotedesktop-Sitzungen')) {
    $ip = & $clean (& $prop $e 2)
    if (& $pub $ip) { & $hit $ip (& $prop $e 0) $(if ($e.Id -eq 21) { 'Remotedesktop-Sitzung begonnen' } else { 'Remotedesktop-Sitzung wieder verbunden' }) $e.TimeCreated 'Rot' }
    elseif ($ip -match '\d') { $inside["$(& $prop $e 0) von $ip"] = 1 + [int]$inside["$(& $prop $e 0) von $ip"] }
}
foreach ($e in @(& $ev @{ LogName = $conLog; Id = 1149; StartTime = $since } 5000 'Remotedesktop-Verbindungen')) {
    $ip = & $clean (& $prop $e 2); if (& $pub $ip) { & $hit $ip "$(& $prop $e 1)\$(& $prop $e 0)" 'Remotedesktop-Verbindung angenommen' $e.TimeCreated 'Gelb' }
}
foreach ($k in @($ok.Keys | Sort-Object { $ok[$_].f })) {
    $o = $ok[$k]; $p = $k.Split('|'); if ($o.l -eq 'Rot' -and (-not $firstOk -or $o.f -lt $firstOk)) { $firstOk = $o.f }
    & $row 'E01' $o.l 'Anmeldung aus dem Internet' "$($p[1]) von $($p[0])" "$($p[2]), $($o.n)-mal, zuerst $(& $when $o.f), zuletzt $(& $when $o.t)" $(if ($o.l -eq 'Rot') { 'Gehört die Adresse nicht zum eigenen Netz oder zu bekannten Personen: Computer sofort vom Netz trennen, eingeschaltet lassen, alle Kennwörter dieses Kunden ändern.' } else { 'Nur ein Hinweis: Ohne Anmeldung auf Netzwerkebene entsteht dieser Eintrag schon vor der Kennwortprüfung.' })
}
foreach ($k in @($ok6.Keys | Sort-Object { $ok6[$_].f } | Select-Object -First 30)) { $o = $ok6[$k]; $p = $k.Split('|'); & $row 'E02' 'Gelb' 'Anmeldung über IPv6' "$($p[1]) von $($p[0])" "$($p[2]), $($o.n)-mal, zuerst $(& $when $o.f), zuletzt $(& $when $o.t)" 'Öffentliche IPv6-Adressen haben auch eigene Geräte im selben Netz. Mit den Adressen der eigenen Computer vergleichen.' }
if ($inside.Count) { & $row 'E03' 'Info' 'Remotedesktop aus dem eigenen Netz oder von bekannten Adressen' "$($inside.Count) Herkünfte" (@($inside.Keys | Sort-Object { -$inside[$_] } | Select-Object -First 25 | ForEach-Object { "$_ ($($inside[$_])-mal)" }) -join '; ') '' }

# 2. Fehlversuche von außen
& $step 'Fehlversuche'
$bad = @{}; $nb = 0; $firstBad = $null; $oldBad = $null
foreach ($e in @(& $ev @{ LogName = 'Security'; Id = 4625; StartTime = $since } 8000 '')) {
    $nb++; $oldBad = $e.TimeCreated; $ip = & $clean (& $prop $e 19); if ((& $pub $ip) -ne 4) { continue }
    if (-not $bad.ContainsKey($ip)) { $bad[$ip] = @{ n = 0; f = $e.TimeCreated; t = $e.TimeCreated; a = @{} } }
    $o = $bad[$ip]; $o.n++; if ($e.TimeCreated -lt $o.f) { $o.f = $e.TimeCreated }; if ($e.TimeCreated -gt $o.t) { $o.t = $e.TimeCreated }; $o.a[(& $prop $e 5).ToLowerInvariant()] = $true
    if (-not $firstBad -or $e.TimeCreated -lt $firstBad) { $firstBad = $e.TimeCreated }
}
foreach ($k in @($bad.Keys | Sort-Object { -$bad[$_].n } | Select-Object -First 25)) {
    $o = $bad[$k]; $good = @($ok.Keys | Where-Object { $_.StartsWith("$k|") -and $ok[$_].l -eq 'Rot' }).Count
    & $row 'E10' $(if ($good) { 'Rot' } else { 'Gelb' }) 'Angriff aus dem Internet' $k "$($o.n) Fehlversuche von $(& $when $o.f) bis $(& $when $o.t), Konten: $(@($o.a.Keys | Sort-Object | Select-Object -First 15) -join ', ')$(if ($o.a.Count -gt 15) { " und $($o.a.Count - 15) weitere" })$(if ($good) { '. Von dieser Adresse gelang auch eine Anmeldung' })" 'Portweiterleitung zu diesem Computer im Router schließen. Nur die Adresse zu sperren reicht nicht.'
}
if ($bad.Count -gt 25) { & $row 'E10' 'Info' 'Angriff aus dem Internet' "$($bad.Count - 25) weitere Adressen" '' '' }

# Wie weit reichen die Protokolle? Ohne diese Angabe wäre "nichts gefunden" irreführend
$reach = $null
foreach ($l in 'Security', $rdpLog, $conLog) {
    $t = & $oldest $l
    if (-not $t) { continue }
    if ($l -eq 'Security') { if ($read -ge $cap) { $t = $lastSeen }; $reach = $t }
    & $row 'E20' $(if ($l -eq 'Security' -and $t -gt $since.AddDays(1)) { 'Gelb' } else { 'Info' }) 'Reichweite' ($l -replace '^Microsoft-Windows-', '') "lesbar ab $(& $when $t), geprüft höchstens $Days Tage$(if ($l -eq 'Security' -and $nb -ge 8000) { ", Fehlversuche nur ab $(& $when $oldBad)" })" $(if ($l -eq 'Security' -and $t -gt $since.AddDays(1)) { 'Für die Zeit davor lässt sich eine Anmeldung nicht ausschließen. Protokollgröße auf mindestens 1 GB erhöhen.' } else { '' })
}
$ap = @(& { try { & auditpol.exe /get '/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}' /r 2>$null } catch { } } | ForEach-Object { [string]$_ } | Where-Object { $_ -match '0CCE9215' }) -join ' '
if ($reach -and $reach -gt $since.AddDays(1)) { $weak += "das Sicherheitsprotokoll reicht nur bis $(& $when $reach) zurück" }
if (-not $sec) { $weak += 'das Sicherheitsprotokoll war nicht lesbar' }
if (@($rows | Where-Object { $_.Id -eq 'E90' -and $_.Fund -like 'Remotedesktop*' }).Count) { $weak += 'die Remotedesktop-Protokolle waren nicht lesbar' }
if ($ap -and $ap -notmatch 'Success|Erfolg') { $weak += 'Windows zeichnet gelungene Anmeldungen nicht auf'; & $row 'E21' 'Gelb' 'Überwachung' 'Gelungene Anmeldungen werden nicht aufgezeichnet' 'Darum zeigen nur die Remotedesktop-Protokolle, ob sich jemand angemeldet hat.' 'In der Richtlinie „Anmelden überwachen“ auf Erfolg und Fehler stellen.' }

& $step 'Neue Konten, Dienste, Aufgaben und Programme'
# 3. Änderungen im ganzen Zeitraum; rot, wenn sie nach einer gelungenen Anmeldung von außen kamen
# (ganzer Zeitraum statt ab dem ersten Fehlversuch: Der Zugang kann schon vor dem Beginn des Protokolls offen gewesen sein)
$start = $since; $hot = [bool]$firstOk
# Nachweislich von Ninite: nur Hinweis. Nicht nach einer Anmeldung aus dem Internet, denn auch echte Fernwartungsprogramme werden missbraucht
$maker = if ($Origin) { & ([scriptblock]::Create($Origin)) } else { $null }; $made = New-Object System.Collections.Generic.List[string]
$from = { param([string]$light, [string]$cmd, $at, [string]$title) if ($maker -and $light -ne 'Info' -and -not ($hot -and $at -ge $firstOk)) { $m = & $maker $cmd $at $title $Proof; if ($m) { $made.Add($m.l); $m.n } } }
$proven = { param([string]$n) "Nachweislich von Ninite (gültige Signatur des Herstellers), nicht gewertet.$(if ($n -eq 'Ninite Agent') { ' Der Agent erlaubt Fernverwaltung: Er muss zu eurem Ninite-Konto gehören.' })" }
$lamp = { param($t) if ($hot -and $t -ge $firstOk.AddHours(-1)) { 'Rot' } else { 'Gelb' } }
foreach ($e in @(& $ev @{ LogName = 'Security'; Id = 1102; StartTime = $since } 20 '')) { & $row 'E30' 'Rot' 'Spuren' 'Sicherheitsprotokoll gelöscht' (& $when $e.TimeCreated) 'Klären, wer es war. Angreifer verwischen so Spuren.' }
foreach ($e in @(& $ev @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Eventlog'; Id = 104; StartTime = $since } 20 '')) { & $row 'E30' (& $lamp $e.TimeCreated) 'Spuren' "Protokoll gelöscht: $(& $prop $e 2)" "$(& $when $e.TimeCreated), durch $(& $prop $e 0)" 'Klären, wer es war.' }
foreach ($e in @(& $ev @{ LogName = 'Security'; Id = 4720; StartTime = $start } 50 '')) { & $row 'E31' (& $lamp $e.TimeCreated) 'Neues Konto' (& $prop $e 0) "$(& $when $e.TimeCreated), angelegt von $(& $prop $e 4)" 'Prüfen, wer das Konto angelegt hat. Unbekanntes Konto sperren, nicht löschen.' }
foreach ($e in @(& $ev @{ LogName = 'Security'; Id = 4728, 4732, 4756; StartTime = $start } 200 '')) {
    if ((& $prop $e 4) -notmatch '^S-1-5-32-(544|555|548|549|551)$|-(512|518|519|520)$') { continue }
    $who = & $prop $e 0; if (-not $who -or $who -eq '-') { $who = & $prop $e 1; try { $who = (New-Object Security.Principal.SecurityIdentifier($who)).Translate([Security.Principal.NTAccount]).Value } catch { } }
    & $row 'E32' (& $lamp $e.TimeCreated) 'Neues Gruppenmitglied' "$who in $(& $prop $e 2)" "$(& $when $e.TimeCreated), durch $(& $prop $e 6)" 'Prüfen, ob das geplant war.'
}
foreach ($e in @(& $ev @{ LogName = 'Security'; Id = 4724, 4722; StartTime = $start } 100 '')) { & $row 'E33' 'Info' 'Konto geändert' (& $prop $e 0) "$(& $when $e.TimeCreated), $(if ($e.Id -eq 4722) { 'eingeschaltet' } else { 'Kennwort gesetzt' }) durch $(& $prop $e 4)" '' }
foreach ($e in @(& $ev @{ LogName = 'System'; ProviderName = 'Service Control Manager'; Id = 7045; StartTime = $start } 100 '')) {
    $path = & $prop $e 1; $odd = $path -match '\\Temp\\|\\AppData\\|\\Users\\|\\PerfLogs\\|ADMIN\$|%COMSPEC%|cmd(\.exe)?\s+/c|powershell'
    $worst = $path -match '\\Temp\\|\\PerfLogs\\|\\Users\\Public\\|ADMIN\$|%COMSPEC%' -or ($odd -and $hot -and $e.TimeCreated -ge $firstOk)
    $l = if ($worst) { 'Rot' } elseif ($odd) { 'Gelb' } elseif ($hot -and $e.TimeCreated -ge $firstOk) { 'Gelb' } else { 'Info' }
    $n = [string](& $from $l $path $e.TimeCreated (& $prop $e 0))
    & $row 'E34' $(if ($n) { 'Info' } else { $l }) 'Neuer Dienst' (& $prop $e 0) "$(& $when $e.TimeCreated), $path" $(if ($n) { & $proven $n } elseif ($odd) { 'Startet aus einem ungewöhnlichen Ordner: Datei prüfen.' } else { '' })
}
try {
    $td = Join-Path $env:SystemRoot 'System32\Tasks'
    foreach ($f in @(Get-ChildItem -LiteralPath $td -Recurse -File -ErrorAction Stop | Where-Object { $_.CreationTime -ge $start -and $_.FullName -notlike '*\Tasks\Microsoft\*' } | Sort-Object CreationTime | Select-Object -First 60)) {
        $cmd = ''; $one = $false; try { $x = [xml](Get-Content -LiteralPath $f.FullName -Raw -ErrorAction Stop); $cmd = [string](@($x.GetElementsByTagName('Command') | ForEach-Object { $_.InnerText }) -join ', '); $one = @($x.GetElementsByTagName('Command')).Count -eq 1 -and -not @($x.GetElementsByTagName('ComHandler')).Count } catch { }
        $l = if ($cmd -match '\\Windows\\Temp\\|\\PerfLogs\\|\\Users\\Public\\' -or ($hot -and $f.CreationTime -ge $firstOk -and $cmd -match '\\Temp\\|\\AppData\\|\\Users\\')) { 'Rot' } elseif ($hot -and $f.CreationTime -ge $firstOk) { 'Gelb' } else { 'Info' }
        $n = if ($one) { [string](& $from $l $cmd $f.CreationTime ($f.FullName.Substring($td.Length))) } else { '' }
        & $row 'E35' $(if ($n) { 'Info' } else { $l }) 'Neue Aufgabe' ($f.FullName.Substring($td.Length)) "$(& $when $f.CreationTime)$(if ($cmd) { ", startet $cmd" })" $(if ($n) { & $proven $n } else { '' })
    }
} catch { & $gone 'Aufgaben' $_.Exception.Message }
$inst = @(foreach ($r in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') {
    foreach ($p in @(Get-ItemProperty -Path $r -ErrorAction SilentlyContinue)) { if ([string]$p.InstallDate -match '^\d{8}$' -and [string]$p.DisplayName -and [string]$p.InstallDate -ge $start.ToString('yyyyMMdd')) { "$($p.DisplayName) ($($p.InstallDate.Substring(6, 2)).$($p.InstallDate.Substring(4, 2)).)" } } })
if ($inst.Count) { & $row 'E36' 'Info' 'Neue Programme' "$($inst.Count) seit $(& $when $start)" ((@($inst | Sort-Object -Unique | Select-Object -First 50)) -join '; ') 'Auf unbekannte Fernwartung achten, z. B. AnyDesk, RustDesk, ScreenConnect.' }
$run = @(foreach ($r in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') {
    $k = Get-Item -Path $r -ErrorAction SilentlyContinue; if ($k) { foreach ($n in $k.GetValueNames()) { $v = [string]$k.GetValue($n); if ($v -match '(?i)^"?([^"]+?\.(exe|cmd|bat|ps1|vbs|js))') { $v = $Matches[1] }; "$n = $v" } } })
if ($run.Count) { & $row 'E37' $(if (($run -join ' ') -match '\\Temp\\|\\PerfLogs\\|\\Users\\Public\\') { 'Rot' } else { 'Info' }) 'Autostart' "$($run.Count) Einträge für alle Benutzer" ($run -join '; ') '' }
try {
    $gn = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([Security.Principal.NTAccount]).Value -replace '^.*\\', ''
    $mem = @(([adsi]"WinNT://$name/$gn,group").psbase.Invoke('Members') | ForEach-Object { ([string]$_.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $_, $null)) -replace '^WinNT://', '' -replace '/', '\' })
    if ($mem.Count) { & $row 'E38' 'Info' 'Administratoren jetzt' "$($mem.Count) Mitglieder" ($mem -join ', ') 'Unbekannte Mitglieder zuerst sperren.' }
} catch { & $gone 'Administratoren' $_.Exception.Message }
$avLog = 'Microsoft-Windows-Windows Defender/Operational'
foreach ($e in @(& $ev @{ LogName = $avLog; Id = 5001; StartTime = $start } 50 '')) { & $row 'E39' (& $lamp $e.TimeCreated) 'Virenschutz' 'Echtzeitschutz ausgeschaltet' (& $when $e.TimeCreated) '' }
$hits = @(& $ev @{ LogName = $avLog; Id = 1006, 1009, 1015, 1116, 1117, 1118, 1119; StartTime = $start } 500 ''); $sorted = $null
if ($Threat -and $hits.Count) { try { $sorted = & ([scriptblock]::Create($Threat)) $hits } catch { } }
if ($sorted) {
    foreach ($y in $sorted.Items) {
        $txt = "$($y.Finds)-mal, zuletzt $(& $when $y.Last)$(if ($y.Path) { ", $($y.Path)" })"
        # Nachweislich bereinigt ist nur ein Hinweis, nach einer Anmeldung aus dem Internet aber nicht: Dann hat vielleicht jemand das Werkzeug mitgebracht
        if ($y.Clean -and (& $lamp $y.Last) -ne 'Rot') { & $row 'E39' 'Info' 'Virenschutz' "Fund bereinigt: $($y.Name)" $txt 'Laut Protokoll hat Defender jede Fundstelle gesäubert, in Quarantäne verschoben oder entfernt. Herkunft klären.' }
        else { & $row 'E39' 'Rot' 'Virenschutz' "Fund: $($y.Name)" "$txt$(if ($y.Clean) { '. Bereinigt, aber nach einer Anmeldung aus dem Internet' } elseif ($y.Failed) { '. Bereinigung gescheitert oder zurückgeholt' } elseif ($y.Back) { '. Nach der Bereinigung erneut gefunden' } else { '. Bereinigung nicht belegt' })" 'Fund im Defender-Verlauf prüfen, vollständig scannen und die Herkunft klären.' }
    }
} else { foreach ($e in @($hits | Where-Object { $_.Id -eq 1116 } | Select-Object -First 50)) { & $row 'E39' 'Rot' 'Virenschutz' "Fund: $(& $prop $e 7)" (& $when $e.TimeCreated) '' } }

& $step 'Offene Ports und Firewall'
# 4. Was ist erreichbar? Dienste, die auf allen Adressen lauschen, und Firewallregeln, die jede Adresse zulassen
$risky = @{ 3389 = 'Remotedesktop'; 445 = 'Dateifreigabe'; 139 = 'Dateifreigabe (alt)'; 135 = 'RPC'; 5985 = 'WinRM'; 5986 = 'WinRM (HTTPS)'; 22 = 'SSH'; 23 = 'Telnet'; 21 = 'FTP'; 5900 = 'VNC'; 1433 = 'SQL Server'; 389 = 'LDAP'; 80 = 'Webserver'; 443 = 'Webserver (HTTPS)' }
$rdpPort = 3389; try { $rdpPort = [int](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction Stop).PortNumber } catch { }
if (-not $risky.ContainsKey($rdpPort)) { $risky[$rdpPort] = 'Remotedesktop' }
$pn = @{}; foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { $pn[[int]$p.Id] = $p.ProcessName }
$listen = @(); $far = @()
if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
    try {
        $all = @(Get-NetTCPConnection -ErrorAction Stop)
        $listen = @($all | Where-Object { [string]$_.State -eq 'Listen' -and $_.LocalAddress -notin '127.0.0.1', '::1' -and $_.LocalPort -lt 49152 } | Sort-Object LocalPort -Unique)
        $ports = @($listen | ForEach-Object { [int]$_.LocalPort })
        $far = @($all | Where-Object { [string]$_.State -ne 'Listen' -and $ports -contains [int]$_.LocalPort -and (& $pub $_.RemoteAddress) -eq 4 })
    } catch { & $gone 'Verbindungen' $_.Exception.Message }
}
foreach ($c in @($far | Select-Object -First 25)) { & $row 'E40' 'Rot' 'Gerade von außen verbunden' "$($c.RemoteAddress) an Port $($c.LocalPort)" "$($risky[[int]$c.LocalPort]) $($pn[[int]$c.OwningProcess]), Zustand $($c.State)" 'Der Port ist gerade aus dem Internet erreichbar: Weiterleitung im Router schließen.' }
$open = @{}; $fwOff = @()
try {
    $fw = New-Object -ComObject HNetCfg.FwPolicy2
    foreach ($p in @(@(1, 'Domäne'), @(2, 'Privat'), @(4, 'Öffentlich'))) { if (-not $fw.FirewallEnabled($p[0])) { $fwOff += $p[1] } }
    foreach ($r in $fw.Rules) {
        if (-not $r.Enabled -or $r.Direction -ne 1 -or $r.Action -ne 1 -or $r.Protocol -notin 6, 256 -or [string]$r.RemoteAddresses -ne '*') { continue }
        foreach ($s in ([string]$r.LocalPorts).Split(',')) {
            $a, $b = $s.Trim() -split '-', 2; if ($s.Trim() -ne '*' -and $a -notmatch '^\d+$') { continue }
            foreach ($q in $risky.Keys) { if (($s.Trim() -eq '*' -and -not $r.ApplicationName -and -not $r.ServiceName) -or ($a -match '^\d+$' -and $q -ge [int]$a -and $q -le [int]$(if ($b) { $b } else { $a }))) { if (-not $open.ContainsKey($q)) { $open[$q] = @{} }; $open[$q][[string]$r.Name] = $true } }
        }
    }
} catch { & $gone 'Firewall' $_.Exception.Message }
if ($fwOff.Count) { & $row 'E41' 'Rot' 'Firewall' "Windows-Firewall aus: $($fwOff -join ', ')" '' 'Wieder einschalten.' }
foreach ($l in @($listen | Where-Object { $risky.ContainsKey([int]$_.LocalPort) })) {
    $q = [int]$l.LocalPort; $any = $open.ContainsKey($q) -or $fwOff.Count
    & $row 'E42' $(if ($any -and $bad.Count -and $q -in $rdpPort, 445) { 'Gelb' } else { 'Info' }) 'Lauscht' "Port $q, $($risky[$q])" "$($pn[[int]$l.OwningProcess]). Firewall: $(if ($open.ContainsKey($q)) { "jede Adresse erlaubt ($(@($open[$q].Keys | Select-Object -First 4) -join ', '))" } elseif ($fwOff.Count) { 'aus' } else { 'keine Regel für jede Adresse' })" $(if ($any -and $bad.Count -and $q -in $rdpPort, 445) { 'Wahrscheinlicher Weg des Angriffs, falls der Router diesen Port weiterleitet.' } else { '' })
}
$other = @($listen | Where-Object { -not $risky.ContainsKey([int]$_.LocalPort) } | ForEach-Object { "$($_.LocalPort) ($($pn[[int]$_.OwningProcess]))" })
if ($other.Count) { & $row 'E43' 'Info' 'Lauscht' "$($other.Count) weitere Ports" (@($other | Select-Object -First 60) -join ', ') '' }
$ts = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue; $nla = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction SilentlyContinue
if ($ts) { & $row 'E44' $(if ([int]$ts.fDenyTSConnections -eq 0 -and $nla -and [int]$nla.UserAuthentication -eq 0) { 'Gelb' } else { 'Info' }) 'Remotedesktop' $(if ([int]$ts.fDenyTSConnections -eq 0) { "eingeschaltet, Port $rdpPort" } else { 'ausgeschaltet' }) "Anmeldung auf Netzwerkebene: $(if ($nla -and [int]$nla.UserAuthentication -eq 1) { 'ja' } else { 'nein' })" '' }
$upnp = @(try { foreach ($m in (New-Object -ComObject HNetCfg.NATUPnP).StaticPortMappingCollection) { "$($m.ExternalPort)/$($m.Protocol) zu $($m.InternalClient):$($m.InternalPort) ($($m.Description))" } } catch { })
if ($upnp.Count) { & $row 'E45' 'Gelb' 'Router' "$($upnp.Count) automatische Portfreigaben (UPnP)" ($upnp -join '; ') 'Diese Freigaben hat ein Gerät selbst im Router angelegt. UPnP im Router ausschalten.' }

$order = @{ Rot = 0; Gelb = 1; Info = 2 }
$json = [ordered]@{ Name = $name; Ok = @($ok.Values | Where-Object { $_.l -eq 'Rot' }).Count; Maybe = @($ok.Values | Where-Object { $_.l -ne 'Rot' }).Count + $ok6.Count; Bad = $bad.Count; BadAgo = $(if ($bad.Count) { [int]((Get-Date) - (@($bad.Values | ForEach-Object { $_.t }) | Sort-Object | Select-Object -Last 1)).TotalHours } else { 0 })
    Far = (@($far | ForEach-Object { [int]$_.LocalPort } | Sort-Object -Unique) -join ', '); Odd = @($rows | Where-Object { $_.Id -in 'E34', 'E35' -and $_.Ampel -eq 'Rot' }).Count; Read = $sec; From = (& $when $reach); Weak = ($weak -join ', '); Proof = @($made)
    Rows = @($rows.ToArray() | Sort-Object { $order[$_.Ampel] }, Id) } | ConvertTo-Json -Depth 4 -Compress
if (-not $Show) { try { $self.PriorityClass = $prio } catch { } }
[pscustomobject]@{ Json = $json }
'@

function Get-DUIntrusionVerdict {
    <# .SYNOPSIS Ergebnis in einem Satz, ohne Kontonamen. "Nichts gefunden" gilt nur, soweit die Protokolle zurückreichen. #>
    param($Result)
    if ([int]$Result.Ok) { return 'Anmeldung aus dem Internet gelungen. Ist die Anmeldung nicht erklärbar, den Computer sofort vom Netz trennen und eingeschaltet lassen.' }
    if (-not $Result.Read) { return 'Das Sicherheitsprotokoll war nicht lesbar, darum ist keine Aussage möglich. Als Administrator starten.' }
    $t = "Keine gelungene Anmeldung aus dem Internet gefunden$(if ($Result.From) { ", soweit das Protokoll zurückreicht ($($Result.From))" })."
    if ($Result.PSObject.Properties['Weak'] -and [string]$Result.Weak) { $t += " Das ist KEINE Entwarnung: $($Result.Weak)." }
    if ([string]$Result.Far) { $t += " Der Computer ist gerade aus dem Internet erreichbar (Port $($Result.Far))." }
    if ([int]$Result.Maybe) { $t += ' Es gibt Hinweise, die zu prüfen sind.' }
    if ([int]$Result.Bad) { $t += " Angriff aus dem Internet von $([int]$Result.Bad) Adresse$(if ([int]$Result.Bad -ne 1) { 'n' })." }
    $t
}

function Get-DUIntrusionReason {
    <# .SYNOPSIS Gruende fuer die Sicherheitsampel, je Zeile Ampel|Text, ohne Konten und Adressen. Das Portal erkennt sie am Wortlaut (findings.php).
        Neue Dienste und Aufgaben stehen einzeln mit Name und Zeitpunkt da (höchstens fünf), damit sich genau dieser Eintrag im Portal als geklärt eintragen lässt. #>
    param($Data)
    if ([int]$Data.Ok) { 'Rot|Anmeldung aus dem Internet gelungen' }
    if ([string]$Data.Far) { "Rot|aus dem Internet erreichbar (Port $($Data.Far))" }
    # Ist der Zugang zu, wird der Punkt nach einem Tag ohne neue Versuche gelb
    if ([int]$Data.Bad) { "$(if ([int]$Data.BadAgo -lt 24) { 'Rot' } else { 'Gelb' })|Kennwortangriff aus dem Internet ($([int]$Data.Bad) Adresse$(if ([int]$Data.Bad -ne 1) { 'n' })$(if ([int]$Data.BadAgo -ge 24) { ', seit über einem Tag keine Versuche mehr' }))" }
    if ([int]$Data.Odd) {
        $n = @(if ($Data.PSObject.Properties['Rows']) { foreach ($r in @($Data.Rows)) { if ($r.Id -in 'E34', 'E35' -and $r.Ampel -eq 'Rot' -and [string]$r.Details -match '^\d\d\.\d\d\.\d{4} \d\d:\d\d:\d\d') {
            $at = $Matches[0]; $t = (([string]$r.Fund) -replace '[^\w\s.\\{}-]', ' ' -replace '\s+', ' ').Trim(); if ($t.Length -gt 60) { $t = $t.Substring(0, 60) }
            "$(if ($r.Id -eq 'E34') { 'Dienst' } else { 'Aufgabe' }) $t vom $at" } } })
        $n = @($n | Sort-Object -Unique)
        # Nur vollständig oder gar nicht: Was hier fehlt, könnte niemand prüfen
        if ($n.Count -eq [int]$Data.Odd -and $n.Count -le 5 -and ($n -join ', ').Length -le 300) { "Rot|verdächtige neue Dienste oder Aufgaben: $($n -join ', ')" } else { "Rot|verdächtige neue Dienste oder Aufgaben ($([int]$Data.Odd))" }
    }
}

$script:DUDhcpDnsBlock = @'
param([int]$Days)
$name = if ($env:COMPUTERNAME) { $env:COMPUTERNAME.ToUpperInvariant() } else { [Environment]::MachineName.ToUpperInvariant() }
$o = [ordered]@{ Name = $name; Dhcp = $false; User = ''; Admin = $false; Fails = 0; Last = ''; Errors = 0; Code = ''; Error = '' }
if (@(Get-Service -Name DHCPServer -ErrorAction SilentlyContinue).Count) {
    $o.Dhcp = $true; $since = (Get-Date).AddDays(-$Days)
    $read = { param([hashtable]$f) try { @(Get-WinEvent -FilterHashtable $f -MaxEvents 20000 -ErrorAction Stop) } catch { if ([string]$_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } } }
    try {
        $c = Get-DhcpServerDnsCredential -ErrorAction Stop
        if ($c -and [string]$c.UserName) {
            $u = ([string]$c.UserName -replace '^.*\\', '' -replace '@.*$', '').Trim(); $o.User = $u; $o.Admin = $u -match '^administrator$'
            try {
                $s = New-Object System.DirectoryServices.DirectorySearcher; $s.Filter = "(&(objectCategory=person)(sAMAccountName=$($u -replace '[\\*()]', '')))"
                $e = $s.FindOne().GetDirectoryEntry(); $e.psbase.RefreshCache(@('tokenGroups', 'objectSid'))
                $sid = @(@($e.psbase.Properties['objectSid']) + @($e.psbase.Properties['tokenGroups']) | ForEach-Object { (New-Object System.Security.Principal.SecurityIdentifier ([byte[]]$_), 0).Value })
                $o.Admin = [bool]@($sid | Where-Object { $_ -match '^S-1-5-21-.+-(500|512|518|519)$' -or $_ -eq 'S-1-5-32-544' }).Count
            } catch { }
            $f = @(& $read @{ LogName = 'Security'; Id = 4771; StartTime = $since } | Where-Object { $_ -and ([string]$_.Properties[0].Value -replace '@.*$', '') -eq $u -and [string]$_.Properties[4].Value -match '^(0x18|24)$' -and [string]$_.Properties[6].Value -match '^(::1|127\.0\.0\.1|::ffff:127\.0\.0\.1)$' })
            $o.Fails = $f.Count; if ($f.Count) { $o.Last = $f[0].TimeCreated.ToString('dd.MM.yyyy HH:mm:ss') }
        }
    } catch { $o.Error = $_.Exception.Message }
    try {
        $e = @(foreach ($l in @(Get-WinEvent -ListLog '*Dhcp*Admin*' -ErrorAction SilentlyContinue | Where-Object { $_.RecordCount })) { & $read @{ LogName = $l.LogName; Id = @(20317, 20318, 20319, 20320, 20322, 20325); StartTime = $since } } ) | Where-Object { $_ }
        $e = @($e); $o.Errors = $e.Count; if ($e.Count -and [string]$e[0].Message -match '(?i)(?:error|meldung|fehlercode)\s+(\d{3,5})') { $o.Code = $Matches[1] }
    } catch { if (-not $o.Error) { $o.Error = $_.Exception.Message } }
}
[pscustomobject]@{ Json = ($o | ConvertTo-Json -Compress) }
'@

function Get-DUDhcpRow {
    <# .SYNOPSIS Ergebnis eines DHCP-Servers als Zeilen: Ampel, Pruefung, Details, Empfehlung, Id. Andere Computer liefern nichts. #>
    param($Data)
    if (-not $Data -or -not $Data.Dhcp) { return }
    $new = { param($a, $p, $d, $e, $id) [pscustomobject]@{ Ampel = $a; Pruefung = $p; Details = $d; Empfehlung = $e; Id = $id } }
    $fix = 'Eigenes Dienstkonto einrichten: Ueberwachung\DHCP-DNS-Konto.cmd oder Menü Prüfen und Überwachen, DHCP-Server und DNS.'
    if ([string]$Data.Error) { & $new 'Info' 'Anmeldedaten nicht geprüft' ([string]$Data.Error) '' 'D09' }
    if ([int]$Data.Fails) { & $new 'Rot' 'DHCP-Server meldet sich mit falschem Kennwort an' "Der DHCP-Server trägt Namen als $($Data.User) im DNS ein, das Kennwort dort stimmt nicht: $($Data.Fails) Fehlversuche, zuletzt $($Data.Last). Das kann das Konto sperren, Namen im DNS veralten." $fix 'D01' }
    elseif ([string]$Data.User -and $Data.Admin) { & $new 'Gelb' 'DHCP-Server nutzt ein Administratorkonto' "Der DHCP-Server trägt Namen als $($Data.User) im DNS ein. Dafür reicht ein einfaches Konto. Ändert jemand das Kennwort, scheitern die Einträge und das Konto wird gesperrt." $fix 'D02' }
    elseif ([string]$Data.User) { & $new 'Info' 'Anmeldedaten für das DNS' "Einfaches Konto $($Data.User), keine Fehlversuche." '' 'D00' }
    elseif (-not [string]$Data.Error) { & $new 'Info' 'Anmeldedaten für das DNS' 'Keine eigenen Anmeldedaten eingetragen, der DHCP-Server nutzt das Computerkonto. Läuft er auf einem Domänencontroller, empfiehlt Microsoft ein eigenes einfaches Konto.' '' 'D03' }
    if ([int]$Data.Errors) { & $new 'Info' 'Namen im DNS nicht eingetragen' "$($Data.Errors) gescheiterte Einträge$(if ([string]$Data.Code) { ", letzter Fehlercode $($Data.Code)$(if ([string]$Data.Code -eq '9017') { ' (Anmeldung am DNS abgelehnt)' })" })." $(if ([int]$Data.Fails) { '' } else { 'Oft gehören die Einträge dem Gerät selbst oder es fehlt eine Reverse-Zone.' }) 'D04' }
}
