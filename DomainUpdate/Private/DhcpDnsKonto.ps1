<#
.SYNOPSIS  WinDomain Toolkit: Anmeldedaten, mit denen der DHCP-Server Namen im DNS einträgt, prüfen und ersetzen.
           Steht dort ein Konto mit altem Kennwort, z. B. administrator, scheitert jeder Eintrag: Windows zählt Fehlanmeldungen von ::1 ohne
           Prozess, das Konto wird gesperrt und Namen im DNS veralten.
             Stand       zeigt nur an: eingetragenes Konto, Fehlversuche, Fehler des DHCP-Servers
             Umstellen   legt ein eigenes einfaches Konto an und trägt es ein. Das Kennwort wird ausgewürfelt, nie angezeigt und nirgends gespeichert.
             Zurueck     entfernt die Anmeldedaten, die Rechte und das Konto wieder
           Vor jeder Änderung Vorschau und Frage, Standard N.
           Erzeugt aus WinDomain Toolkit Plus (build/toolkit-teile.py), Änderungen bitte dort. Konto und Stand sind dieselben, beide Werkzeuge können
           eine Umstellung des anderen fortführen oder zurücknehmen.
#>
param([ValidateSet('', 'Stand', 'Umstellen', 'Zurueck')][string]$Aktion = '', [int]$Warten = 180, [string]$Konto = 'svc-dhcp-dns', [bool]$Auto = $false)
$ErrorActionPreference = 'Stop'
# Auto: Aufruf durch Set-DUDhcpDnsAccount, schon bestätigt. Keine Fragen, kein Protokoll, Rückgabe als Objekt.
$log = ''; $lines = New-Object System.Collections.Generic.List[string]; $result = ''
$dir = Join-Path $env:ProgramData 'DomainUpdate'; if (-not $Auto) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
if (-not $Auto) {
$log = Join-Path $dir "DHCP-DNS-$env:COMPUTERNAME-$(Get-Date -Format 'yyyyMMdd-HHmmss').txt"
try { [IO.File]::WriteAllText($log, "Anmeldedaten des DHCP-Servers für das DNS, $env:COMPUTERNAME, $(Get-Date -Format 'dd.MM.yyyy HH:mm:ss')`r`n", (New-Object Text.UTF8Encoding $true)) } catch { Write-Host "Kein Protokoll möglich: $($_.Exception.Message)" -ForegroundColor Yellow; $log = '' }
}
$rc = 0
$mark = 'WinDomain Toolkit Plus: damit trägt der DHCP-Server Namen im DNS ein'
$stateDir = Join-Path $env:ProgramData 'DomainUpdatePlus\DHCP-DNS'; $stateFile = Join-Path $stateDir 'stand.json'

# Jede Zeile steht sofort in der Datei, also auch nach einem Abbruch. Start-Transcript schreibt dagegen jede leere Ereignissuche als Fehler mit.
function Out-Log([string]$Text) { if ($log) { try { [IO.File]::AppendAllText($log, "$Text`r`n", (New-Object Text.UTF8Encoding $false)) } catch { } } }
function Ask([string]$Text) { if ($Auto) { return $true }; $a = Read-Host "$Text J/N [N]"; Out-Log "$Text $a"; $a -match '^\s*[jJ]' }
function Say([string]$Text, [string]$Color = 'Gray') { if ($Auto) { $lines.Add($Text) } else { Write-Host "  $Text" -ForegroundColor $Color; Out-Log "  $Text" } }
function Head([string]$Text) { if (-not $Auto) { Write-Host ''; Write-Host $Text -ForegroundColor Cyan; Out-Log "`r`n$Text" } }
function Get-Bare([string]$User) { ($User -replace '^.*\\', '' -replace '@.*$', '').Trim().ToLowerInvariant() }
function Get-State { if (Test-Path -LiteralPath $stateFile) { Get-Content -LiteralPath $stateFile -Raw -Encoding UTF8 | ConvertFrom-Json } }
function Save-State($State) { New-Item -ItemType Directory -Path $stateDir -Force | Out-Null; if ($env:OS -eq 'Windows_NT') { & icacls.exe $stateDir /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null }; [IO.File]::WriteAllText($stateFile, ($State | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding $false)) }

function Get-DnsUser([string]$Server) {
    $c = Get-DhcpServerDnsCredential -ComputerName $Server
    if ($c -and [string]$c.UserName) { [pscustomobject]@{ User = [string]$c.UserName; Domain = [string]$c.DomainName } }
}
# Ausfallpartner tragen für dieselben Geräte ein und brauchen dieselben Anmeldedaten
function Get-DhcpNames { @($env:COMPUTERNAME) + @(try { Get-DhcpServerv4Failover -ErrorAction Stop | ForEach-Object { [string]$_.PartnerServer } | Sort-Object -Unique } catch { }) }

function Get-Fails([string]$User, [datetime]$Since) {
    # Nur Fehlversuche mit falschem Kennwort, die dieser Computer selbst gemacht hat
    $u = Get-Bare $User
    try { $all = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4771; StartTime = $Since } -MaxEvents 20000 -ErrorAction Stop) }
    catch { if ([string]$_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return @() }; throw }
    @($all | Where-Object { (Get-Bare ([string]$_.Properties[0].Value)) -eq $u -and [string]$_.Properties[4].Value -match '^(0x18|24)$' -and [string]$_.Properties[6].Value -match '^(::1|127\.0\.0\.1|::ffff:127\.0\.0\.1)$' })
}
function Get-DnsErrors([datetime]$Since) {
    try { $n = @(Get-WinEvent -ListLog '*Dhcp*Admin*' -ErrorAction SilentlyContinue | Where-Object { $_.RecordCount } | ForEach-Object { $_.LogName }) } catch { $n = @() }
    foreach ($l in $n) { try { Get-WinEvent -FilterHashtable @{ LogName = $l; Id = 20317, 20318, 20319, 20320, 20322, 20325; StartTime = $Since } -MaxEvents 5000 -ErrorAction Stop } catch { if ([string]$_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { Say "DHCP-Protokoll nicht lesbar: $($_.Exception.Message)" 'Yellow' } } }
}
function Show-Stand {
    Head "Stand auf $env:COMPUTERNAME, $(Get-Date -Format 'dd.MM.yyyy HH:mm')"
    $st = Get-State; $cur = $null
    foreach ($s in Get-DhcpNames) {
        try { $c = Get-DnsUser $s } catch { Say "DHCP-Server ${s}: nicht lesbar, $($_.Exception.Message)" 'Yellow'; if ($s -eq $env:COMPUTERNAME) { throw }; continue }
        if ($s -eq $env:COMPUTERNAME) { $cur = $c }
        Say "DHCP-Server ${s}: $(if ($c) { "trägt Namen im DNS ein als $($c.Domain)\$($c.User)" } else { 'keine eigenen Anmeldedaten für das DNS eingetragen' })" 'White'
    }
    $since = (Get-Date).AddHours(-24); $label = 'in den letzten 24 Stunden'
    $names = @(); if ($cur) { $names += Get-Bare $cur.User }
    if ($st) { $names += Get-Bare $st.Old; $t = [datetime]::Parse($st.Time, [Globalization.CultureInfo]::InvariantCulture, 'RoundtripKind').ToLocalTime(); $since = $t; $label = "seit der Umstellung am $($t.ToString('dd.MM.yyyy HH:mm:ss'))" }
    foreach ($n in @($names | Where-Object { $_ } | Select-Object -Unique)) {
        try { $f = @(Get-Fails $n $since); Say "Falsches Kennwort für $n, von diesem Server selbst, ${label}: $($f.Count)$(if ($f.Count) { ", zuletzt $($f[0].TimeCreated.ToString('dd.MM. HH:mm:ss'))" })" $(if ($f.Count) { 'Red' } else { 'Green' }) }
        catch { Say "Sicherheitsprotokoll nicht lesbar: $($_.Exception.Message)" 'Yellow' }
    }
    $e = @(Get-DnsErrors $since | Sort-Object TimeCreated -Descending)
    Say "Gescheiterte DNS-Einträge des DHCP-Servers, ${label}: $($e.Count)" $(if ($e.Count) { 'Yellow' } else { 'Green' })
    if ($e.Count) { Say "Letzte Meldung: $(([string]$e[0].Message) -replace '\s+', ' ')" }
    if ($e.Count -and $st) { Say "Kommen die Fehler seit der Umstellung weiter dazu, fehlen $($st.Account) meist Rechte an älteren Einträgen: Mit U noch einmal umstellen, danach fragt das Werkzeug nach den Rechten." 'Yellow' }
    [pscustomobject]@{ Current = $cur; State = $st }
}

function New-Secret {
    # 40 Zeichen, aus jeder Gruppe mindestens eines
    $sets = 'ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '-_.+='
    $all = -join $sets; $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $b = New-Object byte[] 4
    $pick = { param([string]$From) do { $rng.GetBytes($b); $x = [BitConverter]::ToUInt32($b, 0) } while ($x -ge [math]::Floor(4294967296 / $From.Length) * $From.Length); $From[[int]($x % $From.Length)] }
    $s = New-Object Security.SecureString
    foreach ($i in 0..39) { $s.AppendChar((& $pick $(if ($i -lt 4) { $sets[$i] } else { $all }))) }
    $s.MakeReadOnly(); $s
}
function Test-Login([string]$Server, [string]$User, [Security.SecureString]$Secret) {
    $n = New-Object Management.Automation.PSCredential $User, $Secret
    $d = New-Object DirectoryServices.DirectoryEntry "LDAP://$Server/$((Get-ADDomain -Server $Server).DistinguishedName)", $User, $n.GetNetworkCredential().Password
    try { $d.psbase.RefreshCache() } finally { $d.Dispose() }
}
function Set-NodeRight([string]$Server, [string]$Dn, [string]$Sid, [bool]$Add) {
    # Nur die Rechteliste (DACL) wird geschrieben, Eigentümer und Eintrag bleiben
    $d = New-Object DirectoryServices.DirectoryEntry "LDAP://$Server/$($Dn.Replace('/', '\/'))"
    try {
        $d.psbase.Options.SecurityMasks = 'Dacl'
        $r = New-Object DirectoryServices.ActiveDirectoryAccessRule (New-Object Security.Principal.SecurityIdentifier $Sid), 'GenericAll', 'Allow'
        if ($Add) { $d.psbase.ObjectSecurity.AddAccessRule($r) } else { $d.psbase.ObjectSecurity.PurgeAccessRules((New-Object Security.Principal.SecurityIdentifier $Sid)) }
        $d.psbase.CommitChanges()
    } finally { $d.Dispose() }
}
function Get-OldNodes([string]$Server, [string]$Sid) {
    # Legt ein Administrator einen Eintrag an, gehört er nicht dem Konto, sondern der Gruppe (Administratoren, Domänen- oder Organisations-Admins)
    $own = @($Sid); $grp = @(try { $e = New-Object DirectoryServices.DirectoryEntry "LDAP://$Server/<SID=$Sid>"; $e.psbase.RefreshCache(@('tokenGroups')); $e.psbase.Properties['tokenGroups'] | ForEach-Object { (New-Object Security.Principal.SecurityIdentifier ([byte[]]$_), 0).Value } } catch { })
    if ($Sid -match '-500$') { $grp += 'S-1-5-32-544', ($Sid -replace '-500$', '-512'), ($Sid -replace '-500$', '-519') }
    $own += @($grp | Where-Object { $_ -match '^S-1-5-32-544$|-(512|519)$' })
    # Dynamische Einträge (mit Zeitstempel), die das alte Konto angelegt hat. Von Hand angelegte, Zonenköpfe und Domänencontroller bleiben außen vor.
    $dn = (Get-ADDomain -Server $Server).DistinguishedName; $dcs = @(Get-ADDomainController -Filter * -Server $Server | ForEach-Object { ([string]$_.Name).ToLowerInvariant() })
    foreach ($base in "DC=DomainDnsZones,$dn", "DC=ForestDnsZones,$((Get-ADForest -Server $Server).RootDomain.Split('.').ForEach({ "DC=$_" }) -join ',')", "CN=MicrosoftDNS,CN=System,$dn") {
        try { $list = @(Get-ADObject -Server $Server -SearchBase $base -LDAPFilter '(&(objectClass=dnsNode)(!(dNSTombstoned=TRUE)))' -Properties dnsRecord, nTSecurityDescriptor -ErrorAction Stop) } catch { Say "Nicht gelesen: $base ($($_.Exception.Message))"; continue }
        foreach ($o in $list) {
            $n = ([string]$o.Name).ToLowerInvariant()
            if ($n -match '^[@_*]' -or $n -in 'domaindnszones', 'forestdnszones', 'wpad', 'isatap' -or $dcs -contains $n.Split('.')[0]) { continue }
            $rec = @($o.dnsRecord | ForEach-Object { , [byte[]]$_ } | Where-Object { $_.Length -ge 24 })
            if (-not $rec.Count -or @($rec | Where-Object { [BitConverter]::ToUInt32($_, 20) -eq 0 -or [BitConverter]::ToUInt16($_, 2) -notin 1, 12, 28 }).Count) { continue }
            $sd = $o.nTSecurityDescriptor; $si = [Security.Principal.SecurityIdentifier]
            if ($own -contains [string]$sd.GetOwner($si) -or @($sd.GetAccessRules($true, $false, $si) | Where-Object { [string]$_.IdentityReference -eq $Sid -and [string]$_.AccessControlType -eq 'Allow' }).Count) { [string]$o.DistinguishedName }
        }
    }
}
function Get-Dc { if ([int](Get-CimInstance Win32_OperatingSystem).ProductType -eq 2) { $env:COMPUTERNAME } else { [string](Get-ADDomain).PDCEmulator } }

function Invoke-Switch($Stand) {
    $cur = $Stand.Current
    if (-not $cur) { Say 'Hier sind keine Anmeldedaten eingetragen, der DHCP-Server ist also nicht die Quelle der Fehlanmeldungen. Es wird nichts geändert.' 'Yellow'; return }
    Import-Module ActiveDirectory
    $dc = Get-Dc; $dom = Get-ADDomain -Server $dc; $own = Get-ADUser -Server $dc -Filter "sAMAccountName -eq '$Konto'" -Properties Description
    if ($own -and [string]$own.Description -ne $mark) { throw "Das Konto $Konto gibt es schon und es stammt nicht von diesem Werkzeug. Es wird nichts geändert." }
    $servers = @(Get-DhcpNames); $again = (Get-Bare $cur.User) -eq $Konto
    Head 'Vorschau'
    if ($own) { Say "1. Das Konto $($dom.NetBIOSName)\$Konto bekommt ein neues, ausgewürfeltes Kennwort." }
    else { Say "1. Neues Konto $($dom.NetBIOSName)\$Konto, nur Mitglied der Domänen-Benutzer, Kennwort ausgewürfelt und ohne Ablauf." }
    Say "2. Der DHCP-Server trägt Namen im DNS künftig mit diesem Konto ein: $($servers -join ', ')$(if (-not $again) { ". Bisher: $($cur.Domain)\$($cur.User)" })"
    Say '3. Danach auf Nachfrage: Rechte an den DNS-Einträgen, die das bisherige Konto angelegt hat.'
    Say 'Adressen und Geräte bleiben unberührt. Das Kennwort wird weder angezeigt noch gespeichert.'
    if (-not $again) { Say "Das bisher eingetragene Kennwort lässt sich nicht auslesen und darum nicht wiederherstellen. Der Rückweg entfernt die Anmeldedaten ganz." 'Yellow' }
    if (-not (Ask 'Jetzt umstellen?')) { Say 'Nichts geändert.'; return }

    $secret = New-Secret; $new = -not $own
    if ($new) { New-ADUser -Server $dc -Name $Konto -SamAccountName $Konto -UserPrincipalName "$Konto@$($dom.DNSRoot)" -Description $mark -AccountPassword $secret -Enabled $true -PasswordNeverExpires $true -CannotChangePassword $true }
    else { Set-ADAccountPassword -Server $dc -Identity $own.SID -Reset -NewPassword $secret; Enable-ADAccount -Server $dc -Identity $own.SID }
    $done = @()
    try {
        $sid = [string](Get-ADUser -Server $dc -Identity $Konto).SID
        Test-Login $dc "$($dom.NetBIOSName)\$Konto" $secret
        Say 'Konto bereit, Anmeldung geprüft.' 'Green'
        $cred = New-Object Management.Automation.PSCredential "$($dom.NetBIOSName)\$Konto", $secret
        foreach ($s in $servers) {
            try { Set-DhcpServerDnsCredential -ComputerName $s -Credential $cred; $c = Get-DnsUser $s; if (-not $c -or (Get-Bare $c.User) -ne $Konto) { throw 'Der DHCP-Server zeigt das neue Konto nicht an.' }; $done += $s; Say "Eingetragen auf $s." 'Green' }
            catch { if ($s -eq $env:COMPUTERNAME) { throw }; Say "Auf dem Partner $s nicht eingetragen: $($_.Exception.Message) Bitte diese Datei dort ebenfalls starten." 'Yellow' }
        }
    } catch {
        if ($new -and -not $done.Count) { Remove-ADUser -Server $dc -Identity $Konto -Confirm:$false; Say 'Das neue Konto wurde wieder entfernt.' }
        throw
    }
    $prev = $Stand.State
    $state = [ordered]@{ Time = (Get-Date).ToUniversalTime().ToString('o'); Old = $(if ($again -and $prev) { [string]$prev.Old } else { "$($cur.Domain)\$($cur.User)" }); Account = $Konto; Sid = $sid; Servers = $done; Nodes = @(if ($prev -and [string]$prev.Sid -eq $sid) { $prev.Nodes }) }
    Save-State $state

    $old = Get-Bare $state.Old
    try {
        $o = Get-ADUser -Server $dc -Filter "sAMAccountName -eq '$old'"
        $nodes = @(if ($o -and $old -ne $Konto) { Get-OldNodes $dc ([string]$o.SID) | Where-Object { $state.Nodes -notcontains $_ } })
        if ($nodes.Count) {
            Head "$($nodes.Count) dynamische DNS-Einträge hat $old angelegt"
            foreach ($n in @($nodes | Select-Object -First 15)) { Say (($n -split ',')[0..1] -join ', ') }; if ($nodes.Count -gt 15) { Say "und $($nodes.Count - 15) weitere" }
            Say "Ohne eigene Rechte kann $Konto diese Einträge nicht ändern, sie würden veralten. $Konto bekommt das Recht nur an diesen Einträgen, sonst ändert sich nichts daran."
            if (Ask 'Rechte an diesen Einträgen geben?') {
                $ok = @(foreach ($n in $nodes) { try { Set-NodeRight $dc $n $sid $true; $n } catch { Say "Nicht geändert: $n, $($_.Exception.Message)" 'Yellow' } })
                $state.Nodes = @($state.Nodes) + $ok; Save-State $state; Say "Rechte an $($ok.Count) von $($nodes.Count) Einträgen gegeben." 'Green'
            }
        } else { Say "Von $old gibt es keine dynamischen DNS-Einträge, an denen Rechte fehlen." }
    } catch { Say "Die vorhandenen DNS-Einträge ließen sich nicht prüfen: $($_.Exception.Message) Die Umstellung selbst ist gültig." 'Yellow' }
    if (Watch-Result $old) { return }
    Say 'Der DHCP-Dienst verwendet offenbar noch die alten Daten. Ein Neustart des Dienstes dauert wenige Sekunden, die Geräte behalten ihre Adressen.' 'Yellow'
    if (Ask 'DHCP-Dienst jetzt neu starten?') { Restart-Service -Name DHCPServer; Say 'Neu gestartet.'; $null = Watch-Result $old }
}
function Watch-Result([string]$Old) {
    $from = Get-Date; Head "Beobachtung bis $($from.AddSeconds($Warten).ToString('HH:mm:ss')): kommen noch Fehlversuche von ${Old}?"
    do {
        Start-Sleep -Seconds ([math]::Min(15, $Warten)); $f = @(Get-Fails $Old $from)
        if ($f.Count) { Say "Ja, $($f.Count) um $($f[0].TimeCreated.ToString('HH:mm:ss'))." 'Red'; return $false }
        Say "$(Get-Date -Format 'HH:mm:ss') keine"
    } while ((Get-Date) -lt $from.AddSeconds($Warten))
    Say 'Bisher keine neuen Fehlversuche. Die Versuche kamen unregelmäßig: Diese Datei in ein bis zwei Stunden noch einmal starten, sie zeigt dann die Zahl seit der Umstellung.' 'Green'
    $true
}
function Invoke-Undo($Stand) {
    $st = $Stand.State
    if (-not $st) { Say 'Hier wurde nichts umgestellt.' 'Yellow'; return }
    Import-Module ActiveDirectory; $dc = Get-Dc
    Head 'Vorschau'
    Say "1. Anmeldedaten im DHCP-Server entfernen: $($st.Servers -join ', '). Er trägt Namen dann mit dem Computerkonto des Servers ein."
    Say "2. Rechte an $(@($st.Nodes).Count) DNS-Einträgen entfernen und das Konto $($st.Account) löschen."
    Say "Das frühere Konto $($st.Old) wird nicht wieder eingetragen, sein Kennwort ist nicht bekannt." 'Yellow'
    if (-not (Ask 'Jetzt zurücknehmen?')) { Say 'Nichts geändert.'; return }
    foreach ($s in @($st.Servers)) {
        $c = Get-DnsUser $s
        if (-not $c -or (Get-Bare $c.User) -ne (Get-Bare $st.Account)) { Say "Auf $s steht inzwischen etwas anderes, das bleibt."; continue }
        $p = @{ ComputerName = $s; Confirm = $false }; if ((Get-Command Remove-DhcpServerDnsCredential).Parameters.ContainsKey('Force')) { $p.Force = $true }
        Remove-DhcpServerDnsCredential @p
        if (Get-DnsUser $s) { throw "Die Anmeldedaten auf $s sind noch eingetragen." }; Say "Entfernt auf $s." 'Green'
    }
    # Nur wenn das Konto wirklich das eigene ist, werden Rechte und Konto entfernt
    $u = Get-ADUser -Server $dc -Filter "sAMAccountName -eq '$($st.Account)'" -Properties Description
    if (-not $u -or [string]$u.SID -ne [string]$st.Sid -or [string]$u.Description -ne $mark) { Say "Das Konto $($st.Account) ist nicht mehr das von diesem Werkzeug angelegte. Konto und Rechte bleiben." 'Yellow'; return }
    foreach ($n in @($st.Nodes | Where-Object { $_ })) { try { Set-NodeRight $dc $n $st.Sid $false } catch { Say "Nicht geändert: $n, $($_.Exception.Message)" 'Yellow' } }
    Remove-ADUser -Server $dc -Identity $u.SID -Confirm:$false; Say "Konto $($st.Account) gelöscht." 'Green'
    Remove-Item -LiteralPath $stateFile; Say 'Zurückgenommen.' 'Green'
}

try {
    if (-not (Get-Command Get-DhcpServerDnsCredential -ErrorAction SilentlyContinue)) { throw 'Auf diesem Computer fehlen die DHCP-Werkzeuge. Bitte auf dem DHCP-Server starten.' }
    if ($Auto -and [int](Get-CimInstance Win32_OperatingSystem).ProductType -ne 2) { throw 'Dieser DHCP-Server ist kein Domänencontroller. Bitte Ueberwachung\DHCP-DNS-Konto.cmd dort (Auswahl H) direkt starten. Es wurde nichts geändert.' }
    $stand = Show-Stand
    if (-not $Aktion) {
        $a = Read-Host "U = umstellen$(if ($stand.State) { ', R = zurücknehmen' }), Enter = beenden"
        $Aktion = switch -Regex ($a) { '^\s*[uU]' { 'Umstellen' } '^\s*[rR]' { 'Zurueck' } default { 'Stand' } }
    }
    if ($Aktion -eq 'Umstellen') { Invoke-Switch $stand | Out-Null } elseif ($Aktion -eq 'Zurueck') { Invoke-Undo $stand | Out-Null }
    if ($Auto) {
        $c = Get-DnsUser $env:COMPUTERNAME; $isOwn = $c -and (Get-Bare $c.User) -eq $Konto
        if ($Aktion -eq 'Umstellen') { if (-not $isOwn) { $rc = 1 }; $result = if ($isOwn) { "Der DHCP-Server nutzt jetzt $Konto." } else { 'Nicht umgestellt.' } }
        else { if ($isOwn) { $rc = 1 }; $result = if ($isOwn) { 'Nicht zurückgenommen.' } else { "Der DHCP-Server nutzt $Konto nicht mehr." } }
    }
} catch { $rc = 1; $result = $_.Exception.Message; if (-not $Auto) { Say "Fehler: $result" 'Red'; Say ([string]$_.InvocationInfo.PositionMessage) } }
finally { if ($log) { Write-Host "Protokoll: $log" } }
if ($Auto) { return [pscustomobject]@{ Ok = $rc -eq 0; Result = $result; Lines = $lines.ToArray() } }
exit $rc
