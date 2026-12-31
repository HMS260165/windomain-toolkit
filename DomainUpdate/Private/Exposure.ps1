# Exposure.ps1 - Angriffe von außen und Anmeldedaten des DHCP-Servers für das DNS (v5.9). Wird von DomainUpdate.psm1 geladen.
# Beide Prüfungen laufen bei jeder Loganalyse und beim Neuerfassen der Sicherheitsampel mit. Die Prüfblöcke stehen in ExposureBlocks.ps1.
# Schreibt nur der DHCP-Server-Teil, und nur über Set-DUDhcpDnsAccount.

function Test-DUPlusHost([version]$Before) {
    # Läuft das Modul im Gateway von WinDomain Toolkit Plus (mit -Before nur ältere Fassungen)? Dort prüft Plus selbst (Angriffe ab 0.41, DHCP ab 0.43),
    # führt eigene Gründe für die Ampel und hält Kontonamen von der KI fern. Darum liefert das Toolkit dort keine eigenen Zeilen.
    $m = @(Get-Module DomainUpdatePlus)[0]; [bool]($m -and (-not $Before -or $m.Version -lt $Before))
}

function Get-DUExposureState([hashtable]$Config) {
    $s = @{}; $f = Join-Path (Split-Path (Get-DULogAnalysisCachePath $Config)) 'angriff-dhcp.json'
    if (Test-Path -LiteralPath $f) { try { foreach ($p in (Get-Content -LiteralPath $f -Raw -Encoding UTF8 | ConvertFrom-Json).PSObject.Properties) { $s[$p.Name] = $p.Value } } catch { } }
    $s
}
function Save-DUExposureState([hashtable]$Config, [string]$Kind, [hashtable]$New) {
    # Schlüssel: Art|Computer, z. B. A|SERVER01. $null entfernt den Eintrag. Nach acht Tagen verfällt der Stand.
    if (-not $New.Count) { return }
    $s = Get-DUExposureState $Config; $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    foreach ($k in $New.Keys) { if ($null -eq $New[$k]) { $s.Remove("$Kind|$k") } else { $s["$Kind|$k"] = [pscustomobject]@{ at = $now; r = @($New[$k]) } } }
    foreach ($k in @($s.Keys)) { if ([long]$s[$k].at -lt $now - 8 * 86400) { $s.Remove($k) } }
    try { $s | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path (Split-Path (Get-DULogAnalysisCachePath $Config)) 'angriff-dhcp.json') -Encoding UTF8 -WhatIf:$false } catch { Write-DULog "Angriffsprüfung speichern: $($_.Exception.Message)" 'WARN' }
}
function Join-DUExposureLight([string]$Computer, $Rating, [hashtable]$State) {
    # Ampel und Gründe um die letzten Prüfungen ergänzen, höchstens acht Tage alt
    $pc = ($Computer -split '\.')[0].ToUpper(); $min = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - 8 * 86400
    $add = @(foreach ($k in 'A', 'D') { $e = $State["$k|$pc"]; if ($e -and [long]$e.at -ge $min) { foreach ($r in @($e.r | Where-Object { $_ })) { , ([string]$r).Split('|', 2) } } })
    if (-not $add.Count) { return $Rating }
    $light = $Rating.Light
    if (@($add | Where-Object { $_[0] -eq 'Rot' }).Count) { $light = 'Rot' } elseif ($light -ne 'Rot') { $light = 'Gelb' }
    [pscustomobject]@{ Light = $light; Reasons = (@($add | ForEach-Object { $_[1] }) + @($Rating.Reasons | Where-Object { $_ })) -join '; ' }
}

function Get-DUAdWindowsComputer([switch]$Server) {
    $ctx = Get-DUAdContext
    Search-DUAd -Base $ctx.Dn -Filter "(&(objectCategory=computer)(operatingSystem=Windows*$(if ($Server) { 'Server*' }))(!(userAccountControl:1.2.840.113556.1.4.803:=2)))" -Props 'dNSHostName', 'name' | ForEach-Object { if ($_.dNSHostName) { [string]$_.dNSHostName } else { [string]$_.name } } | Where-Object { $_ } | Sort-Object -Unique
}

function New-DUExposureRow($Computer, $Ampel, $Bereich, $Pruefung, $Details, $Empfehlung, $Id, [int]$Days) {
    [pscustomobject]@{ Computer = $Computer; Ampel = $Ampel; Bereich = $Bereich; Pruefung = $Pruefung; Anzahl = ''; Zeitraum = "letzte $Days Tage"; Details = [string]$Details; Beispiel = ''; Empfehlung = [string]$Empfehlung; Doku = ''; Id = $Id }
}

function Get-DUIntrusionCheck {
    <#
    .SYNOPSIS  Angriffsprüfung: Hat sich jemand aus dem Internet angemeldet oder es versucht? Was wurde danach angelegt (Konten, Dienste, Aufgaben,
               Programme)? Was ist von außen erreichbar? Nur lesen. Läuft auch bei jeder Loganalyse und beim Neuerfassen der Sicherheitsampel mit.
    .DESCRIPTION  "Nichts gefunden" gilt nur, soweit das Sicherheitsprotokoll zurückreicht. Das Ergebnis nennt den Zeitpunkt.
               Eigene öffentliche Adressen (Büro, VPN) stehen in LogAnalysis.KnownAddresses und zählen nicht als Angriff.
    .PARAMETER ComputerName  Computer; ohne Angabe alle aktiven Windows-Computer aus dem AD (im Lokal-Update-Tool dieser Computer).
    .PARAMETER Days          Zeitraum in Tagen (Standard 30).
    .PARAMETER Findings      Nur das Ergebnis und Rot/Gelb, ohne Hinweise.
    .EXAMPLE   Get-DUIntrusionCheck -ComputerName PC01 -Days 30 | Format-List Ampel, Bereich, Pruefung, Details, Empfehlung
    #>
    [CmdletBinding()] param([string[]]$ComputerName, [ValidateRange(1, 90)][int]$Days = 30, [switch]$Findings, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    if (-not $ComputerName) { $ComputerName = @(if (Test-DULokal) { $env:COMPUTERNAME } else { Get-DUAdWindowsComputer }) }
    $area = 'Angriff von außen'; $known = @((Get-DULogAnalysisSettings $cfg).KnownAddresses | Where-Object { $_ }) -join ','
    Write-DULog "Angriffsprüfung: $(@($ComputerName).Count) Computer, $Days Tage …"
    $new = @{}; $order = @{ Rot = 0; Gelb = 1; Info = 2 }
    foreach ($r in @(Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock ([scriptblock]::Create($script:DUIntrusionBlock)) -ArgumentList @($Days, $known, $false, $script:DUOriginBlock, [string[]]@(Get-DUOriginProof), $script:DUThreatBlock) -Credential $Credential)) {
        $pc = (([string]$r.ComputerName) -split '\.')[0].ToUpper(); $d = $null; $err = [string]$r.Error
        if ($r.Ok -and $r.Data) { try { $d = [string]$r.Data.Json | ConvertFrom-Json } catch { $err = 'Antwort unlesbar' } }
        if (-not $d) { New-DUExposureRow $pc 'Gelb' $area 'Nicht geprüft' $err 'Computer einschalten, WinRM und Adminrechte prüfen, dann erneut prüfen.' 'E99' $Days; continue }
        $new[$pc] = @(Get-DUIntrusionReason $d); if ($d.PSObject.Properties['Proof']) { Add-DUOriginProof $pc $d.Proof }
        $amp = if ([int]$d.Ok) { 'Rot' } elseif ([string]$d.Far -or [int]$d.Bad -or [int]$d.Maybe -or -not $d.Read) { 'Gelb' } else { 'Info' }
        New-DUExposureRow $pc $amp $area 'Ergebnis' (Get-DUIntrusionVerdict $d) '' 'E00' $Days
        foreach ($x in @($d.Rows | Sort-Object { $order[[string]$_.Ampel] }, Id)) {
            if ($Findings -and $x.Ampel -notin 'Rot', 'Gelb') { continue }
            New-DUExposureRow $pc ([string]$x.Ampel) ([string]$x.Bereich) ([string]$x.Fund) $x.Details $x.Empfehlung ([string]$x.Id) $Days
        }
    }
    Save-DUExposureState $cfg 'A' $new
}

function Get-DUDhcpDnsCheck {
    <#
    .SYNOPSIS  Prüft auf DHCP-Servern, mit welchem Konto sie Namen im DNS eintragen. Stimmt das Kennwort dort nicht mehr, zählt Windows laufend
               Fehlanmeldungen von ::1, das Konto wird gesperrt und Namen im DNS veralten. Nur lesen. Computer ohne DHCP-Server liefern nichts.
    .PARAMETER ComputerName  Server; ohne Angabe alle aktiven Windows-Server aus dem AD.
    .EXAMPLE   Get-DUDhcpDnsCheck | Format-Table Computer, Ampel, Pruefung, Details -Wrap
    #>
    [CmdletBinding()] param([string[]]$ComputerName, [ValidateRange(1, 90)][int]$Days = 7, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath; $given = [bool]$ComputerName; $new = @{}
    if (-not $given) { $ComputerName = @(Get-DUAdWindowsComputer -Server) }
    foreach ($r in @(Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock ([scriptblock]::Create($script:DUDhcpDnsBlock)) -ArgumentList @($Days) -Credential $Credential)) {
        $pc = (([string]$r.ComputerName) -split '\.')[0].ToUpper(); $d = $null; $err = [string]$r.Error
        if ($r.Ok -and $r.Data) { try { $d = [string]$r.Data.Json | ConvertFrom-Json } catch { $err = 'Antwort unlesbar' } }
        if (-not $d) { New-DUExposureRow $pc 'Info' 'DHCP und DNS' 'Nicht geprüft' $err '' 'D99' $Days; continue }
        $rows = @(Get-DUDhcpRow $d)
        foreach ($x in $rows) { New-DUExposureRow $pc $x.Ampel 'DHCP und DNS' $x.Pruefung $x.Details $x.Empfehlung $x.Id $Days }
        if (-not $d.Dhcp) { $new[$pc] = $null } elseif ($rows.Id -notcontains 'D09') { $new[$pc] = @(switch ($rows.Id) { 'D01' { 'Rot|DHCP-Server meldet sich am DNS mit falschem Kennwort an' } 'D02' { 'Gelb|DHCP-Server nutzt ein Administratorkonto für das DNS' } }) }
    }
    Save-DUExposureState $cfg 'D' $new
}

function Set-DUDhcpDnsAccount {
    <#
    .SYNOPSIS  Richtet auf einem DHCP-Server ein eigenes einfaches Konto (svc-dhcp-dns) ein, mit dem er Namen im DNS einträgt, oder nimmt das zurück.
    .DESCRIPTION  Das Kennwort wird auf dem DHCP-Server ausgewürfelt, nie angezeigt und nirgends gespeichert. Ausfallpartner werden mit umgestellt.
               An dynamischen DNS-Einträgen des bisherigen Kontos bekommt das neue Konto Rechte. Adressen und Geräte bleiben unberührt.
               Das bisher eingetragene Kennwort lässt sich nicht auslesen: -Undo entfernt die Anmeldedaten ganz, statt das alte Konto wieder einzutragen.
               Aus der Ferne nur, wenn der DHCP-Server Domänencontroller ist. Sonst dort Ueberwachung\DHCP-DNS-Konto.cmd starten.
    .EXAMPLE   Set-DUDhcpDnsAccount -ComputerName SERVER01 -WhatIf
    .EXAMPLE   Set-DUDhcpDnsAccount -ComputerName SERVER01 -Undo
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')] param([Parameter(Mandatory)][string]$ComputerName, [switch]$Undo, [pscredential]$Credential)
    $pc = ($ComputerName -split '\.')[0].ToUpper()
    if (-not $PSCmdlet.ShouldProcess($pc, $(if ($Undo) { 'Anmeldedaten für das DNS entfernen, Konto svc-dhcp-dns löschen' } else { 'Konto svc-dhcp-dns einrichten und im DHCP-Server für das DNS eintragen' }))) { return }
    $sb = [scriptblock]::Create([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'DhcpDnsKonto.ps1'), [Text.Encoding]::UTF8))
    Write-DULog "DHCP-Server ${pc}: $(if ($Undo) { 'Dienstkonto für das DNS zurücknehmen' } else { 'Dienstkonto für das DNS einrichten' }) …"
    $r = @(Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $sb -ArgumentList @($(if ($Undo) { 'Zurueck' } else { 'Umstellen' }), 60, 'svc-dhcp-dns', $true) -Credential $Credential)[0]
    $d = if ($r -and $r.Ok) { @($r.Data | Where-Object { $_ -and $_.PSObject.Properties['Lines'] })[-1] }
    if (-not $d) { throw "${pc}: $(if ($r -and $r.Error) { $r.Error } else { 'keine Antwort' }). Ob etwas geändert wurde, zeigt Ueberwachung\DHCP-DNS-Konto.cmd auf dem DHCP-Server (Auswahl H)." }
    foreach ($l in @($d.Lines)) { Write-DULog "${pc}: $l" }
    Write-DULog "${pc}: $($d.Result)" $(if ($d.Ok) { 'OK' } else { 'ERROR' })
    [pscustomobject]@{ Computer = $pc; Ok = [bool]$d.Ok; Ergebnis = [string]$d.Result; Verlauf = (@($d.Lines) -join "`n") }
}

function Get-DUExposureFindings {
    # Beide Prüfungen für Loganalyse und Sicherheitsampel. Scheitert eine, bleibt das übrige Ergebnis gültig.
    param([string[]]$ComputerName, [int]$Days, [hashtable]$Config, [hashtable]$Settings, [pscredential]$Credential)
    if (-not $ComputerName -or (Test-DUPlusHost)) { return }
    $p = @{ ComputerName = $ComputerName; Days = $Days; Config = $Config }; if ($Credential) { $p.Credential = $Credential }
    if ($Settings.Intrusion) { try { Get-DUIntrusionCheck @p -Findings } catch { Write-DULog "Angriffsprüfung: $($_.Exception.Message)" 'WARN' } }
    # Auf nicht erreichbare Computer weist schon die Angriffsprüfung hin
    if ($Settings.DhcpDns -and -not (Test-DULokal)) { try { Get-DUDhcpDnsCheck @p | Where-Object { $_.Id -ne 'D99' } } catch { Write-DULog "DHCP-Prüfung: $($_.Exception.Message)" 'WARN' } }
}
