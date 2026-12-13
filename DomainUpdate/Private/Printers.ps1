# =============================================================================
# DomainUpdate v3.9 - Druckerverwaltung: Druckserver, Drucker, Treiber, Zuweisung per GPO, Bericht
# Ändern: Vorschau (-WhatIf), Rückfrage, Sicherung (Druckereinstellungen als JSON, Backup-GPO).
# =============================================================================

$script:DUPrinterCse = '{BC75B1ED-5833-4858-9BB8-CBF0B166DF9D}'
$script:DUPrinterTool = '{A8C42CEA-CDB8-4388-97F4-5831F933DA84}'

$script:PrinterInventoryBlock = {
    $o = [ordered]@{ Server = $env:COMPUTERNAME; Spooler = ''; IsDC = $false; RestrictDrivers = $null; Printers = @(); Drivers = @(); Ports = @() }
    try { $o.Spooler = [string](Get-Service Spooler -ErrorAction Stop).Status } catch { $o.Spooler = 'unbekannt' }
    try { $o.IsDC = ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4) } catch { }
    try { $o.RestrictDrivers = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' -Name RestrictDriverInstallationToAdministrators -ErrorAction Stop).RestrictDriverInstallationToAdministrators } catch { }
    if ($o.Spooler -ne 'Running') { return [pscustomobject]$o }
    $ports = @{}; try { foreach ($p in Get-PrinterPort -ErrorAction Stop) { $ports[$p.Name] = $p.PrinterHostAddress; $o.Ports += [pscustomobject]@{ Name = $p.Name; Host = $p.PrinterHostAddress; Description = $p.Description } } } catch { }
    try {
        foreach ($d in Get-PrinterDriver -ErrorAction Stop) {
            $o.Drivers += [pscustomobject]@{ Name = $d.Name; Manufacturer = $d.Manufacturer; Version = $(try { $v = [decimal][uint64]$d.DriverVersion; '{0}.{1}.{2}.{3}' -f @(281474976710656, 4294967296, 65536, 1 | ForEach-Object { [math]::Floor($v / $_) % 65536 }) } catch { [string]$d.DriverVersion })
                Type = "Typ $($d.MajorVersion)"; Environment = $d.PrinterEnvironment; PackageAware = $(try { [bool]$d.IsPackageAware } catch { $null }); Inf = $d.InfPath }
        }
    } catch { }
    try {
        foreach ($p in Get-Printer -ErrorAction Stop) {
            $jobs = 0; try { $jobs = @(Get-PrintJob -PrinterName $p.Name -ErrorAction Stop).Count } catch { }
            $o.Printers += [pscustomobject]@{ Name = $p.Name; ShareName = $p.ShareName; Shared = $p.Shared; Published = $p.Published; Driver = $p.DriverName; Port = $p.PortName
                IP = $ports[$p.PortName]; Location = $p.Location; Comment = $p.Comment; Status = [string]$p.PrinterStatus; Type = [string]$p.Type; Jobs = $jobs }
        }
    } catch { }
    [pscustomobject]$o
}
function Get-DUPrintServer {
    <# .SYNOPSIS  Druckserver ermitteln: Konfiguration Printers.Servers, sonst Server mit im AD veröffentlichten Druckern; mit -Discover zusätzlich alle Server im AD nach freigegebenen Druckern absuchen (WinRM). #>
    [CmdletBinding()] param([hashtable]$Config, [switch]$Discover, [pscredential]$Credential)
    $cfg = if ($Config) { $Config } else { Import-DUConfig }
    $s = @($cfg.Printers.Servers | Where-Object { $_ })
    if ($s) { return $s }
    $s = @(try { @(Search-DUAd -Base (Get-DUAdContext).Dn -Filter '(objectClass=printQueue)' -Props 'serverName' | ForEach-Object { [string]$_.serverName } | Where-Object { $_ } | Sort-Object -Unique) } catch { @() })
    if ($s -or -not $Discover) { return $s }
    $f = @(Find-DUPrintServer -Credential $Credential)
    $hit = @($f | Where-Object { [int]$_.Freigegeben -gt 0 } | ForEach-Object Target)
    if (-not $hit) { $hit = @($f | Where-Object { [int]$_.Drucker -gt 0 } | ForEach-Object Target) }
    $hit
}
$script:PrintServerProbeBlock = {
    $o = [ordered]@{ Spooler = ''; Drucker = 0; Freigegeben = 0; IsDC = $false }
    try { $o.Spooler = [string](Get-Service Spooler -ErrorAction Stop).Status } catch { $o.Spooler = 'fehlt' }
    try { $o.IsDC = ([int](Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4) } catch { }
    if ($o.Spooler -eq 'Running') {
        try { $p = @(Get-Printer -ErrorAction Stop | Where-Object { $_.DriverName -notmatch '(?i)Microsoft|Remote Desktop|OneNote|XPS|PDF|Fax' -and $_.PortName -notmatch '^(PORTPROMPT|nul|FILE|SHRFAX|TS\d+)' }); $o.Drucker = $p.Count; $o.Freigegeben = @($p | Where-Object { $_.Shared }).Count } catch { }
    }
    [pscustomobject]$o
}
function Find-DUPrintServer {
    <#
    .SYNOPSIS  Sucht Druckserver: fragt alle aktiven Server aus dem AD (oder -ComputerName) per WinRM nach Druckwarteschlange und freigegebenen Druckern. Ändert nichts.
    .EXAMPLE   Find-DUPrintServer | Format-Table
    #>
    [CmdletBinding()] param([string[]]$ComputerName, [pscredential]$Credential)
    if (-not $ComputerName) {
        $ctx = Get-DUAdContext
        $ComputerName = @(Search-DUAd -Base $ctx.Dn -Filter '(&(objectCategory=computer)(operatingSystem=*Server*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))' -Props 'dNSHostName', 'name' | ForEach-Object { if ($_.dNSHostName) { [string]$_.dNSHostName } else { [string]$_.name } } | Where-Object { $_ } | Sort-Object -Unique)
    }
    if (-not $ComputerName) { return }
    foreach ($r in @(Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:PrintServerProbeBlock -Credential $Credential)) {
        $n = ($r.ComputerName -split '\.')[0].ToUpper()
        if ($r.Ok) { [pscustomobject]@{ Server = $n; Target = $r.ComputerName; Spooler = $r.Data.Spooler; Drucker = [int]$r.Data.Drucker; Freigegeben = [int]$r.Data.Freigegeben; IsDC = [bool]$r.Data.IsDC; Error = '' } }
        else { [pscustomobject]@{ Server = $n; Target = $r.ComputerName; Spooler = '?'; Drucker = 0; Freigegeben = 0; IsDC = $false; Error = [string]$r.Error } }
    }
}
function Get-DUPrinterInventory {
    <#
    .SYNOPSIS  Drucker, Treiber und Anschlüsse der Druckserver (Status, Freigabe, Veröffentlichung, Aufträge, Treibertyp 3/4).
    .EXAMPLE   (Get-DUPrinterInventory -ComputerName SERVER01).Printers | Format-Table
    #>
    [CmdletBinding()] param([string[]]$ComputerName, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    if (-not $ComputerName) { $ComputerName = @(Get-DUPrintServer -Config $cfg) }
    if (-not $ComputerName) { throw 'Kein Druckserver bekannt: -ComputerName angeben oder Printers.Servers in der Konfiguration setzen.' }
    foreach ($r in @(Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:PrinterInventoryBlock -Credential $Credential)) {
        if (-not $r.Ok) { Write-DULog "$($r.ComputerName) : Drucker | FEHLER: $($r.Error)" 'WARN'; continue }
        $d = $r.Data; $d.Server = ($r.ComputerName -split '\.')[0].ToUpper()
        foreach ($p in @($d.Printers)) { $p | Add-Member -NotePropertyName Server -NotePropertyValue $d.Server -Force; $p | Add-Member -NotePropertyName Unc -NotePropertyValue $(if ($p.Shared) { "\\$($d.Server)\$($p.ShareName)" } else { '' }) -Force }
        foreach ($x in @($d.Drivers)) { $x | Add-Member -NotePropertyName Server -NotePropertyValue $d.Server -Force }
        $d
    }
}
function Get-DUPrinter {
    <# .SYNOPSIS  Alle Drucker der Druckserver als flache Liste (für Tabellen/Export). #>
    [CmdletBinding()] param([string[]]$ComputerName, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    foreach ($s in @(Get-DUPrinterInventory @PSBoundParameters)) { @($s.Printers) }
}
$script:PrinterChangeBlock = {
    param([string]$Action, [hashtable]$P)
    $res = [ordered]@{ Server = $env:COMPUTERNAME; Action = $Action; Steps = @(); Backup = $null }
    switch ($Action) {
        'Add' {
            if ($P.IP) {
                $port = if ($P.Port) { $P.Port } else { "IP_$($P.IP)" }
                if (-not (Get-PrinterPort -Name $port -ErrorAction SilentlyContinue)) { Add-PrinterPort -Name $port -PrinterHostAddress $P.IP; $res.Steps += "Anschluss $port ($($P.IP)) angelegt" }
                $P.Port = $port
            }
            if (-not (Get-PrinterDriver -Name $P.Driver -ErrorAction SilentlyContinue)) { Add-PrinterDriver -Name $P.Driver; $res.Steps += "Treiber '$($P.Driver)' aus dem Treiberspeicher installiert" }
            $a = @{ Name = $P.Name; DriverName = $P.Driver; PortName = $P.Port }
            if ($P.ShareName) { $a.Shared = $true; $a.ShareName = $P.ShareName }
            if ($P.Location) { $a.Location = $P.Location }; if ($P.Comment) { $a.Comment = $P.Comment }; if ($P.Publish) { $a.Published = $true }
            Add-Printer @a; $res.Steps += "Drucker '$($P.Name)' angelegt$(if ($P.ShareName) { ", freigegeben als $($P.ShareName)" })$(if ($P.Publish) { ', im AD veröffentlicht' })"
        }
        default {
            $pr = Get-Printer -Name $P.Name -ErrorAction Stop
            $res.Backup = $pr | Select-Object Name, ShareName, Shared, Published, DriverName, PortName, Location, Comment
            if ($Action -eq 'Remove') { Remove-Printer -Name $P.Name; $res.Steps += "Drucker '$($P.Name)' entfernt" }
            else {
                $s = @{ Name = $P.Name }
                foreach ($k in 'ShareName', 'Location', 'Comment', 'DriverName', 'PortName') { if ($P.ContainsKey($k)) { $s[$k] = $P[$k] } }
                if ($P.ContainsKey('Shared')) { $s.Shared = [bool]$P.Shared }; if ($P.ContainsKey('Published')) { $s.Published = [bool]$P.Published }
                Set-Printer @s; $res.Steps += "Drucker '$($P.Name)' geändert: $((@($s.Keys | Where-Object { $_ -ne 'Name' } | ForEach-Object { "$_=$($s[$_])" })) -join ', ')"
            }
        }
    }
    [pscustomobject]$res
}
function Invoke-DUPrinterChange {
    param([string]$ComputerName, [string]$Action, [hashtable]$P, [hashtable]$Config, [pscredential]$Credential)
    $r = @(Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:PrinterChangeBlock -ArgumentList $Action, $P -Credential $Credential)[0]
    if (-not $r.Ok) { throw "$ComputerName : $($r.Error)" }
    if ($r.Data.Backup) { $f = Save-DUAdSnapshot -Name "Printer_$($ComputerName)_$($P.Name)" -Object $r.Data.Backup -Config $Config; Write-DULog "Sicherung der Druckereinstellungen: $f" }
    Write-DULog "$ComputerName : $(@($r.Data.Steps) -join '; ')" 'OK'
    $r.Data
}
function Add-DUPrinter {
    <#
    .SYNOPSIS  Drucker auf dem Druckserver anlegen: TCP/IP-Anschluss, Treiber (muss im Treiberspeicher sein, sonst vorher
               Install-DUPrinterDriver), Freigabe, optional im AD veröffentlichen.
    .EXAMPLE   Add-DUPrinter -ComputerName SERVER01 -Name 'Empfang-MFP' -Driver 'HP Universal Printing PCL 6' -IP 192.168.1.50 -ShareName Empfang -Location 'EG Empfang' -Publish
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$ComputerName, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Driver, [string]$IP, [string]$Port, [string]$ShareName,
          [string]$Location, [string]$Comment, [switch]$Publish, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    if (-not $IP -and -not $Port) { throw '-IP oder -Port angeben.' }
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    if (-not $PSCmdlet.ShouldProcess($ComputerName, "Drucker '$Name' anlegen (Treiber '$Driver', $(if ($IP) { "IP $IP" } else { "Anschluss $Port" })$(if ($ShareName) { ", Freigabe $ShareName" })$(if ($Publish) { ', veröffentlichen' }))")) { return }
    Invoke-DUPrinterChange -ComputerName $ComputerName -Action Add -P @{ Name = $Name; Driver = $Driver; IP = $IP; Port = $Port; ShareName = $ShareName; Location = $Location; Comment = $Comment; Publish = [bool]$Publish } -Config $cfg -Credential $Credential
}
function Set-DUPrinter {
    <#
    .SYNOPSIS  Drucker ändern (Freigabe, Veröffentlichung, Standort, Kommentar, Treiber, Anschluss). Alte Einstellungen werden gesichert.
    .EXAMPLE   Set-DUPrinter -ComputerName SERVER01 -Name 'Empfang-MFP' -Published $true -Location 'EG'
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$ComputerName, [Parameter(Mandatory)][string]$Name, [Nullable[bool]]$Shared, [string]$ShareName, [Nullable[bool]]$Published, [string]$Location, [string]$Comment,
          [string]$DriverName, [string]$PortName, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $p = @{ Name = $Name }
    foreach ($k in 'ShareName', 'Location', 'Comment', 'DriverName', 'PortName') { if ($PSBoundParameters.ContainsKey($k)) { $p[$k] = $PSBoundParameters[$k] } }
    if ($null -ne $Shared) { $p.Shared = [bool]$Shared }; if ($null -ne $Published) { $p.Published = [bool]$Published }
    if ($p.Count -lt 2) { throw 'Nichts zu ändern.' }
    if (-not $PSCmdlet.ShouldProcess("$ComputerName\$Name", "ändern: $((@($p.Keys | Where-Object { $_ -ne 'Name' } | ForEach-Object { "$_=$($p[$_])" })) -join ', ')")) { return }
    Invoke-DUPrinterChange -ComputerName $ComputerName -Action Set -P $p -Config $cfg -Credential $Credential
}
function Remove-DUPrinter {
    <# .SYNOPSIS  Drucker vom Druckserver entfernen. Einstellungen werden vorher gesichert (Cache\AdBackup). #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$ComputerName, [Parameter(Mandatory)][string]$Name, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    if (-not $PSCmdlet.ShouldProcess("$ComputerName\$Name", 'Drucker ENTFERNEN (Einstellungen werden gesichert)')) { return }
    Invoke-DUPrinterChange -ComputerName $ComputerName -Action Remove -P @{ Name = $Name } -Config $cfg -Credential $Credential
}
function Install-DUPrinterDriver {
    <#
    .SYNOPSIS  Druckertreiber aus einem INF-Ordner auf Druckserver oder Clients installieren (Ordner wird per WinRM kopiert,
               pnputil /add-driver, Add-PrinterDriver). Auf Clients vorinstallierte Treiber vermeiden Adminabfragen beim
               Verbinden (seit PrintNightmare dürfen Benutzer standardmäßig keine Treiber installieren).
    .EXAMPLE   Install-DUPrinterDriver -ComputerName SERVER01 -InfFolder 'D:\Treiber\HP_UPD' -DriverName 'HP Universal Printing PCL 6'
    .EXAMPLE   Install-DUPrinterDriver -ComputerName (Get-DUTargetComputer).Name -InfFolder 'D:\Treiber\HP_UPD' -DriverName 'HP Universal Printing PCL 6'
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string[]]$ComputerName, [Parameter(Mandatory)][string]$InfFolder, [Parameter(Mandatory)][string]$DriverName, [pscredential]$Credential)
    if (-not (Test-Path -LiteralPath $InfFolder)) { throw "Ordner $InfFolder nicht gefunden." }
    if (-not @(Get-ChildItem -LiteralPath $InfFolder -Recurse -Filter *.inf -ErrorAction SilentlyContinue)) { throw "Keine .inf-Datei in $InfFolder." }
    if (-not $PSCmdlet.ShouldProcess(($ComputerName -join ', '), "Druckertreiber '$DriverName' aus $InfFolder installieren")) { return }
    foreach ($c in $ComputerName) {
        $short = ($c -split '\.')[0]
        try {
            if ($short -ieq $env:COMPUTERNAME -or $c -in 'localhost', '.') {
                $out = & pnputil.exe /add-driver (Join-Path $InfFolder '*.inf') /subdirs /install 2>&1
                Add-PrinterDriver -Name $DriverName -ErrorAction Stop
            } else {
                $sp = @{ ComputerName = $c; ErrorAction = 'Stop' }
                $cr = if ($Credential) { $Credential } else { Get-DUStoredCredential -ComputerName $c }; if ($cr) { $sp.Credential = $cr }
                $s = New-PSSession @sp
                try {
                    $dst = 'C:\Windows\Temp\DomainUpdate-Treiber'
                    Invoke-Command -Session $s { param($d) Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory $d -Force | Out-Null } -ArgumentList $dst
                    Copy-Item -Path (Join-Path $InfFolder '*') -Destination $dst -Recurse -ToSession $s -Force
                    $out = Invoke-Command -Session $s { param($d, $n) $o = & pnputil.exe /add-driver (Join-Path $d '*.inf') /subdirs /install 2>&1; Add-PrinterDriver -Name $n -ErrorAction Stop; Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue; $o } -ArgumentList $dst, $DriverName
                } finally { Remove-PSSession $s }
            }
            Write-DULog "$short : Druckertreiber '$DriverName' installiert" 'OK'
            [pscustomobject]@{ ComputerName = $short; Ok = $true; Message = 'installiert' }
        } catch { Write-DULog "$short : Druckertreiber | FEHLER: $($_.Exception.Message)" 'WARN'; [pscustomobject]@{ ComputerName = $short; Ok = $false; Message = $_.Exception.Message } }
    }
}

# --------------------------- Druckerzuweisung per GPO ---------------------------
function ConvertFrom-DUPrintersXml {
    param([string]$Xml, [string]$GpoName = '', [string]$LinkedTo = '')
    if (-not $Xml) { return }
    [xml]$x = $Xml
    foreach ($p in @($x.Printers.SharedPrinter) + @($x.Printers.PortPrinter) + @($x.Printers.LocalPrinter)) {
        if (-not $p) { continue }
        $pp = $p.Properties
        $fn = $p.SelectSingleNode('Filters'); $tg = Get-DUGppTarget $fn
        [pscustomobject]@{ Path = $(if ($pp.path) { [string]$pp.path } else { "$($pp.ipAddress) ($($p.name))" }); Name = [string]$p.name; Kind = 'GPO-Einstellung'; Type = $p.LocalName
            Action = switch ([string]$pp.action) { 'C' { 'Erstellen' } 'R' { 'Ersetzen' } 'U' { 'Aktualisieren' } 'D' { 'Löschen' } default { [string]$pp.action } }; ActionCode = [string]$pp.action
            Default = ($pp.default -eq '1'); Filters = $(if ($fn) { Format-DUGppFilter $fn } else { '' }); Disabled = ($p.disabled -eq '1')
            Groups = $tg.GroupNames; GroupObjects = $tg.Groups; GroupText = $(if ($tg.GroupNames) { $tg.GroupNames -join ' oder ' } else { 'alle' }); Systems = $tg.Systems; SystemsText = $script:DUSystemsText[$tg.Systems]; OrgUnit = $tg.OrgUnit; OtherFilters = $tg.Other
            Source = "GPO $GpoName"; GpoName = $GpoName; LinkedTo = $LinkedTo; Uid = [string]$p.uid; ScriptPath = '' }
    }
}
function ConvertFrom-DUPrinterScript {
    # Druckerverbindungen aus Skripttext (testbar): VBS AddWindowsPrinterConnection, printui /in, Add-Printer -ConnectionName, con2prt
    param([string]$Text, [string]$Source, [string]$ScriptPath)
    $mk = { param($p, $a) [pscustomobject]@{ Path = $p; Name = ($p -split '\\')[-1]; Kind = 'Anmeldeskript'; Type = 'Skript'; Action = $a; ActionCode = ''; Default = $null; Filters = ''; Disabled = $false
            Groups = @(); GroupObjects = @(); GroupText = '(laut Skript)'; Systems = ''; SystemsText = ''; OrgUnit = ''; OtherFilters = 0; Source = $Source; GpoName = ''; LinkedTo = ''; Uid = ''; ScriptPath = $ScriptPath; Part = 'Skript' } }
    $seen = @{}
    $pats = @(
        @('(?im)AddWindowsPrinterConnection\s*\(?\s*"(\\\\[^"]+)"', 'VBS'),
        @('(?im)printui(?:\.dll)?[^\r\n]*?/in\b[^\r\n]*?/n\s*(?:"(\\\\[^"]+)"|(\\\\\S+))', 'printui'),
        @('(?im)printui(?:\.dll)?[^\r\n]*?/n\s*(?:"(\\\\[^"]+)"|(\\\\\S+))[^\r\n]*?/in\b', 'printui'),
        @('(?im)Add-Printer\b[^\r\n]*-ConnectionName\s+(?:["''](\\\\[^"'']+)["'']|(\\\\\S+))', 'PowerShell'),
        @('(?im)con2prt[^\r\n]*?/c[d]?\s+(?:"(\\\\[^"]+)"|(\\\\\S+))', 'con2prt'))
    foreach ($pt in $pats) {
        foreach ($m in [regex]::Matches($Text, $pt[0])) {
            $p = ($m.Groups | Select-Object -Skip 1 | Where-Object { $_.Success -and $_.Value } | Select-Object -First 1).Value
            if ($p -and -not $seen[$p.ToLower()]) { $seen[$p.ToLower()] = 1; & $mk $p $pt[1] }
        }
    }
}
function ConvertFrom-DUDeployedPrinter {
    # AD-Objekte msPrint-ConnectionPolicy ("Bereitgestellte Drucker" aus der Druckverwaltung) -> Objekte (testbar)
    param([object[]]$Objects, [object[]]$Gpos)
    foreach ($o in @($Objects | Where-Object { $_ })) {
        $dn = [string]$o.distinguishedName
        $guid = if ($dn -match '(?i)CN=(\{[0-9A-F-]{36}\}),CN=Policies') { $Matches[1].ToUpper() } else { '' }
        $part = if ($dn -match '(?i)PushedPrinterConnections,CN=Machine') { 'Computer' } else { 'Benutzer' }
        $g = @($Gpos | Where-Object { ([string]$_.Guid).ToUpper() -eq $guid })[0]
        $path = if ($o.uNCName) { [string]$o.uNCName } else { "\\$($o.serverName)\$($o.printerName)" }
        [pscustomobject]@{ Path = $path; Name = [string]$o.printerName; Kind = 'Bereitgestellter Drucker'; Type = 'msPrint-ConnectionPolicy'; Action = 'Verbinden'; ActionCode = ''; Default = $null; Filters = '(Sicherheitsfilter der GPO)'; Disabled = $false
            Groups = @(); GroupObjects = @(); GroupText = '(GPO-Sicherheitsfilter)'; Systems = ''; SystemsText = ''; OrgUnit = ''; OtherFilters = 0
            Source = "GPO $(if ($g) { $g.Name } else { $guid }) (Bereitgestellte Drucker)"; GpoName = $(if ($g) { $g.Name } else { '' }); LinkedTo = $(if ($g) { $g.LinkedTo } else { '' }); Uid = $dn; ScriptPath = ''; Part = $part }
    }
}
function Get-DUPrinterMap {
    <#
    .SYNOPSIS  Alle bestehenden Druckerzuweisungen: Gruppenrichtlinien-Einstellungen (Printers.xml in JEDER GPO, Benutzer und Computer),
               "Bereitgestellte Drucker" (Druckverwaltung, AD-Objekte msPrint-ConnectionPolicy) und Anmeldeskripte. Ohne RSAT.
    .EXAMPLE   Get-DUPrinterMap | Format-Table Path, GroupText, SystemsText, Part, Source
    #>
    [CmdletBinding()] param([switch]$NoScripts, [switch]$NoDeployed)
    $gpos = @(Get-DUGpo)
    foreach ($g in $gpos) {
        foreach ($part in 'User', 'Machine') {
            $f = Join-Path $g.Path "$part\Preferences\Printers\Printers.xml"
            if (Test-Path $f) { try { ConvertFrom-DUPrintersXml -Xml (Get-Content $f -Raw -Encoding UTF8) -GpoName $g.Name -LinkedTo $g.LinkedTo | ForEach-Object { $_ | Add-Member -NotePropertyName Part -NotePropertyValue $(if ($part -eq 'User') { 'Benutzer' } else { 'Computer' }) -PassThru } } catch { Write-DULog "Printers.xml in '$($g.Name)': $($_.Exception.Message)" 'WARN' } }
        }
    }
    if (-not $NoDeployed) {
        try {
            $ctx = Get-DUAdContext
            $objs = @(Search-DUAd -Base "CN=Policies,CN=System,$($ctx.Dn)" -Filter '(objectClass=msPrint-ConnectionPolicy)' -Props 'distinguishedName', 'printerName', 'serverName', 'uNCName')
            ConvertFrom-DUDeployedPrinter -Objects $objs -Gpos $gpos
        } catch { Write-DULog "Bereitgestellte Drucker: $($_.Exception.Message)" 'WARN' }
    }
    if (-not $NoScripts) {
        foreach ($sf in @(Get-DULogonScriptFile -Gpos $gpos)) {
            $t = try { Get-Content $sf.File.FullName -Raw -ErrorAction Stop } catch { '' }
            if ($t) { ConvertFrom-DUPrinterScript -Text $t -Source "Anmeldeskript $($sf.File.Name) ($($sf.Where))" -ScriptPath $sf.File.FullName | ForEach-Object { $_.GpoName = $sf.GpoName; $_ } }
        }
    }
}
function New-DUPrinterXmlEntry {
    param([string]$Path, [ValidateSet('C', 'R', 'U', 'D')][string]$Action = 'U', [bool]$Default = $false, [object[]]$Groups, [ValidateSet('Clients', 'Servers', 'All')][string]$Systems = 'Clients')
    $esc = { param($s) [Security.SecurityElement]::Escape([string]$s) }
    $name = ($Path -split '\\')[-1]
    $flt = New-DUGppFilterXml -Groups $Groups -Systems $Systems
    $img = @{ C = 0; R = 1; U = 2; D = 3 }[$Action]
    "<SharedPrinter clsid=`"{9A5E9697-9095-436d-A0EE-4D128FDFBCE5}`" name=`"$(& $esc $name)`" status=`"$(& $esc $name)`" image=`"$img`" changed=`"$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')`" uid=`"{$(([guid]::NewGuid()).ToString().ToUpper())}`" bypassErrors=`"1`"><Properties action=`"$Action`" comment=`"`" path=`"$(& $esc $Path)`" location=`"`" default=`"$([int]$Default)`" skipLocal=`"0`" deleteAll=`"0`" persistent=`"0`" deleteMaps=`"0`" port=`"`"/>$flt</SharedPrinter>"
}
function Set-DUPrintersXml {
    param([string]$Xml, [string]$Entry, [string]$RemoveUid, [string]$RemovePath)
    if (-not $Xml) { $Xml = '<?xml version="1.0" encoding="utf-8"?><Printers clsid="{1F577D12-3D1B-471e-A1B7-060317597B9C}"></Printers>' }
    [xml]$x = $Xml; $root = $x.DocumentElement
    if ($Entry) {
        [xml]$e = $Entry
        $newF = if ($e.SharedPrinter.Filters) { $e.SharedPrinter.Filters.OuterXml } else { '' }
        foreach ($d in @($root.SelectNodes('SharedPrinter'))) { $oldF = if ($d.Filters) { $d.Filters.OuterXml } else { '' }; if ($d.Properties.path -ieq $e.SharedPrinter.Properties.path -and $oldF -eq $newF) { [void]$root.RemoveChild($d) } }
        [void]$root.AppendChild($x.ImportNode($e.DocumentElement, $true))
    }
    foreach ($d in @($root.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })) {
        if (($RemoveUid -and $d.uid -eq $RemoveUid) -or ($RemovePath -and $d.Properties.path -ieq $RemovePath)) { [void]$root.RemoveChild($d) }
    }
    $sw = New-Object IO.StringWriter; $x.Save($sw); $sw.ToString() -replace 'encoding="utf-16"', 'encoding="utf-8"'
}
function New-DUPrinterMap {
    <#
    .SYNOPSIS  Freigegebenen Drucker per Gruppenrichtlinien-Einstellung verbinden (GPO 'DomainUpdate - Drucker' wird bei Bedarf
               angelegt und verknüpft), Zielgruppe per Sicherheitsgruppe, standardmäßig nur auf Arbeitsplätzen, optional als Standarddrucker.
    .EXAMPLE   New-DUPrinterMap -Path '\\SERVER01\Empfang' -Group 'GG-Empfang' -Default
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$Path, [string[]]$Group, [switch]$Default, [ValidateSet('Clients', 'Servers', 'All')][string]$Systems = 'Clients',
          [string]$GpoName = 'DomainUpdate - Drucker', [string]$LinkTo, [string]$ConfigPath, [hashtable]$Config)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    if ($Path -notmatch '^\\\\[^\\]+\\[^\\]+$') { throw "Pfad bitte als \\Server\Freigabe angeben: $Path" }
    $grp = @(foreach ($g in @($Group | Where-Object { $_ })) { Resolve-DUGroup $g })
    $entry = New-DUPrinterXmlEntry -Path $Path -Default ([bool]$Default) -Groups $grp -Systems $Systems
    $gpo = @(Get-DUGpo -Name $GpoName)[0]; if (-not $LinkTo) { $LinkTo = (Get-DUAdContext).Dn }
    $desc = "Drucker $Path$(if ($Default) { ' (Standarddrucker)' }) für $(if ($grp) { $grp.Name -join ' oder ' } else { 'alle Benutzer' }), $(@{ Clients = 'nur Arbeitsplätze'; Servers = 'nur Server'; All = 'alle Systeme' }[$Systems]) in GPO '$GpoName'$(if (-not $gpo) { " (neu, verknüpft mit $LinkTo)" })"
    if (-not $PSCmdlet.ShouldProcess($GpoName, "Drucker zuweisen: $desc")) { return }
    if (-not $gpo) { Assert-DUModule GroupPolicy; $null = New-DUGpo -Name $GpoName -LinkTo $LinkTo -Status ComputerSettingsDisabled -Comment 'Druckerzuweisungen (DomainUpdate)' -Confirm:$false; Start-Sleep -Seconds 3; $gpo = @(Get-DUGpo -Name $GpoName)[0]; if (-not $gpo) { throw "GPO '$GpoName' noch nicht lesbar - bitte erneut versuchen." } }
    else { try { Backup-DUGpo -Name $GpoName -Comment 'vor Druckerzuweisung' -Config $cfg | Out-Null } catch { throw "Sicherung fehlgeschlagen - keine Änderung ($($_.Exception.Message))" } }
    $f = Join-Path $gpo.Path 'User\Preferences\Printers\Printers.xml'
    New-Item -ItemType Directory -Path (Split-Path $f) -Force | Out-Null
    $old = if (Test-Path $f) { Get-Content $f -Raw -Encoding UTF8 } else { '' }
    [IO.File]::WriteAllText($f, (Set-DUPrintersXml -Xml $old -Entry $entry), (New-Object Text.UTF8Encoding($false)))
    $ver = Update-DUGpoVersion -Gpo $gpo -User -UserExtension $script:DUPrinterCse -Tool $script:DUPrinterTool
    Write-DULog "Druckerzuweisung: $desc (GPO-Version $ver)" 'OK'
}
function Get-DUPrinterMapChange {
    # Änderungsplan für Set-DUPrinterMap (testbar)
    param($Current, [hashtable]$Bound, [string]$Path, $Default, [string[]]$Group, [string]$Systems, [string]$Action, [scriptblock]$Resolver = { param($n) Resolve-DUGroup $n })
    $ch = @(); $attrs = @{}; $props = @{}
    if ($Bound.ContainsKey('Path') -and $Path -and $Path -ne $Current.Path) {
        if ($Path -notmatch '^\\\\[^\\]+\\[^\\]+$') { throw "Pfad bitte als \\Server\Freigabe angeben: $Path" }
        $n = ($Path -split '\\')[-1]; $props.path = $Path; $attrs.name = $n; $attrs.status = $n; $ch += "Drucker $($Current.Path) -> $Path" }
    if ($Bound.ContainsKey('Default') -and $null -ne $Default -and [bool]$Default -ne [bool]$Current.Default) { $props.default = [int][bool]$Default; $ch += "Standarddrucker $(if ($Current.Default) { 'ja' } else { 'nein' }) -> $(if ($Default) { 'ja' } else { 'nein' })" }
    if ($Bound.ContainsKey('Action') -and $Action -and $Action -ne $Current.ActionCode) { $props.action = $Action; $ch += "Aktion $($Current.ActionCode) -> $Action" }
    $t = Get-DUGppTargetChange -Current $Current -Bound $Bound -Group $Group -Systems $Systems -Resolver $Resolver
    [pscustomobject]@{ Changes = @($ch + $t.Changes); Attrs = $attrs; Props = $props; SetFilters = $t.SetFilters; Filters = $t.Filters }
}
function Set-DUPrinterMap {
    <#
    .SYNOPSIS  Bestehende Druckerzuweisung (Gruppenrichtlinien-Einstellung, freigegebener Drucker) ändern - in DERSELBEN GPO, derselbe Eintrag.
               Nicht angegebene Werte bleiben unverändert. Vorher Sicherung der GPO.
    .EXAMPLE   Set-DUPrinterMap -GpoName 'DomainUpdate - Drucker' -Uid '{…}' -Path '\\SERVER01\Empfang2' -Default $true -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$GpoName, [Parameter(Mandatory)][string]$Uid, [ValidateSet('User', 'Machine')][string]$Part = 'User', [string]$Path, [Nullable[bool]]$Default, [string[]]$Group,
          [ValidateSet('Clients', 'Servers', 'All')][string]$Systems, [ValidateSet('C', 'R', 'U', 'D')][string]$Action, [string]$ConfigPath, [hashtable]$Config)
    $gpo = @(Get-DUGpo -Name $GpoName)[0]; if (-not $gpo) { throw "GPO '$GpoName' nicht gefunden." }
    $f = Join-Path $gpo.Path "$Part\Preferences\Printers\Printers.xml"; if (-not (Test-Path $f)) { throw "In '$GpoName' gibt es keine Druckerzuweisungen ($Part)." }
    $old = Get-Content $f -Raw -Encoding UTF8
    $cur = @(ConvertFrom-DUPrintersXml -Xml $old -GpoName $GpoName | Where-Object Uid -eq $Uid)[0]; if (-not $cur) { throw "Zuweisung $Uid in '$GpoName' nicht gefunden." }
    if ($cur.Type -ne 'SharedPrinter' -and $PSBoundParameters.ContainsKey('Path')) { throw "Lokale/TCP-IP-Drucker ($($cur.Type)) bitte im GPO-Editor ändern." }
    $plan = Get-DUPrinterMapChange -Current $cur -Bound $PSBoundParameters -Path $Path -Default $Default -Group $Group -Systems $Systems -Action $Action
    if (-not $plan.Changes) { Write-DULog "Drucker $($cur.Path): keine Änderung."; return }
    $desc = "Drucker $($cur.Path) in GPO '$GpoName': $($plan.Changes -join '; ')"
    if (-not $PSCmdlet.ShouldProcess($GpoName, "Druckerzuweisung ändern: $desc")) { return }
    $new = Edit-DUGppXmlEntry -Xml $old -Uid $Uid -Attrs $plan.Attrs -Props $plan.Props -Filters $plan.Filters -SetFilters:$plan.SetFilters
    try { Backup-DUGpo -Name $GpoName -Comment 'vor Ändern Drucker' -Config (Get-DUConfigOrDefault $Config $ConfigPath) | Out-Null } catch { throw "Sicherung fehlgeschlagen - keine Änderung ($($_.Exception.Message))" }
    [IO.File]::WriteAllText($f, $new, (New-Object Text.UTF8Encoding($false)))
    $ver = if ($Part -eq 'User') { Update-DUGpoVersion -Gpo $gpo -User -UserExtension $script:DUPrinterCse -Tool $script:DUPrinterTool } else { Update-DUGpoVersion -Gpo $gpo }
    Write-DULog "Druckerzuweisung geändert: $desc (GPO-Version $ver)" 'OK'
}
function Remove-DUPrinterMap {
    <# .SYNOPSIS  Druckerzuweisung aus einer GPO entfernen (per Uid oder Pfad). Vorher Sicherung. #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$GpoName, [string]$Uid, [string]$Path, [string]$ConfigPath, [hashtable]$Config)
    if (-not $Uid -and -not $Path) { throw '-Uid oder -Path angeben.' }
    $gpo = @(Get-DUGpo -Name $GpoName)[0]; if (-not $gpo) { throw "GPO '$GpoName' nicht gefunden." }
    $f = Join-Path $gpo.Path 'User\Preferences\Printers\Printers.xml'; if (-not (Test-Path $f)) { throw "In '$GpoName' gibt es keine Druckerzuweisungen (Benutzerteil)." }
    if (-not $PSCmdlet.ShouldProcess($GpoName, "Druckerzuweisung $(if ($Path) { $Path } else { $Uid }) entfernen")) { return }
    Backup-DUGpo -Name $GpoName -Comment 'vor Entfernen Drucker' -Config (Get-DUConfigOrDefault $Config $ConfigPath) | Out-Null
    [IO.File]::WriteAllText($f, (Set-DUPrintersXml -Xml (Get-Content $f -Raw -Encoding UTF8) -RemoveUid $Uid -RemovePath $Path), (New-Object Text.UTF8Encoding($false)))
    $ver = Update-DUGpoVersion -Gpo $gpo -User
    Write-DULog "Druckerzuweisung $(if ($Path) { $Path } else { $Uid }) aus '$GpoName' entfernt (GPO-Version $ver). Bereits verbundene Drucker bleiben, bis eine Löschen-Aktion sie entfernt." 'OK'
}

# ------------------------------------ Bericht ----------------------------------
function Get-DUPrinterFindings {
    # Hinweise/Best Practices aus dem Inventar (testbar)
    param([object[]]$Inventory, [object[]]$Maps, [object[]]$Network)
    $row = { param($lvl, $obj, $txt) [pscustomobject]@{ Bewertung = $lvl; Objekt = $obj; Hinweis = $txt } }
    foreach ($s in @($Inventory)) {
        if ($s.IsDC -and $s.Spooler -eq 'Running') { & $row 'Kritisch' $s.Server 'Druckwarteschlange läuft auf einem Domänencontroller - deaktivieren (PrintNightmare), Drucker auf einen Mitgliedsserver verlagern' }
        if ($s.RestrictDrivers -eq 0) { & $row 'Kritisch' $s.Server 'RestrictDriverInstallationToAdministrators = 0: Benutzer dürfen Treiber installieren (unsicher)' }
        foreach ($p in @($s.Printers)) {
            if (-not $p.Shared -and $p.Type -ne 'Connection') { & $row 'Hinweis' "$($s.Server)\$($p.Name)" 'nicht freigegeben' }
            if ($p.Shared -and -not $p.Published) { & $row 'Hinweis' "$($s.Server)\$($p.Name)" 'nicht im AD veröffentlicht (Suche im Verzeichnis findet ihn nicht)' }
            if ($p.Status -and $p.Status -notin 'Normal', '0', 'Idle', 'Printing') { & $row 'Warnung' "$($s.Server)\$($p.Name)" "Status: $($p.Status)" }
            if ([int]$p.Jobs -gt 20) { & $row 'Warnung' "$($s.Server)\$($p.Name)" "$($p.Jobs) Aufträge in der Warteschlange" }
            $drv = @($s.Drivers | Where-Object Name -eq $p.Driver)[0]
            if ($drv -and $drv.Type -eq 'Typ 3' -and $drv.PackageAware -eq $false) { & $row 'Warnung' "$($s.Server)\$($p.Name)" "Treiber '$($p.Driver)' ist Typ 3 und nicht paketfähig: Benutzer ohne Adminrechte können den Drucker nicht verbinden, wenn der Treiber nicht vorinstalliert ist (Install-DUPrinterDriver auf Clients oder paketfähigen/Typ-4-Treiber verwenden)" }
            $n = @($Network | Where-Object { $_.IP -and $_.IP -eq $p.IP })[0]
            if ($n -and $n.Supplies -match '(\d+)\s*%' ) { foreach ($m in [regex]::Matches([string]$n.Supplies, '([^,;]+?)\s*(\d+)\s*%')) { if ([int]$m.Groups[2].Value -le 10) { & $row 'Warnung' "$($s.Server)\$($p.Name)" "Verbrauchsmaterial niedrig: $($m.Groups[1].Value.Trim()) $($m.Groups[2].Value) %" } } }
        }
        $used = @($s.Printers | ForEach-Object Driver)
        foreach ($d in @($s.Drivers | Where-Object { $used -notcontains $_.Name -and $_.Name -notmatch '(?i)Microsoft|Remote Desktop|OneNote|XPS|PDF|Fax' })) { & $row 'Hinweis' "$($s.Server): $($d.Name)" 'Treiber wird von keinem Drucker verwendet (kann entfernt werden)' }
    }
    $shared = @($Inventory | ForEach-Object { @($_.Printers) } | Where-Object Shared | ForEach-Object { "\\$($_.Server)\$($_.ShareName)".ToLower() })
    foreach ($m in @($Maps)) { if ($m.Path -like '\\*' -and $shared -and $shared -notcontains $m.Path.ToLower()) { & $row 'Warnung' $m.Path "Zuweisung ($($m.Source)) zeigt auf eine Freigabe, die es auf den Druckservern nicht (mehr) gibt" } }
}
function Export-DUPrinterReport {
    <#
    .SYNOPSIS  Druckerbericht: Drucker je Server, Treiber, Zuweisungen per GPO, Verbrauchsmaterial (aus dem Netzwerkscan), Hinweise.
    .EXAMPLE   Export-DUPrinterReport -Format Html,Pdf -Open
    #>
    [CmdletBinding()]
    param([string[]]$ComputerName, [ValidateSet('Html', 'Pdf', 'Csv')][string[]]$Format = @('Html', 'Csv'), [string]$Path, [switch]$Open, [string]$ConfigPath, [hashtable]$Config, [object]$Data)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $D = if ($Data) { $Data } else {
        $x = @{ Inv = @(); Maps = @(); Net = @() }
        try { $x.Inv = @(Get-DUPrinterInventory -ComputerName $ComputerName -Config $cfg) } catch { Write-DULog "Drucker: $($_.Exception.Message)" 'WARN' }
        try { $x.Maps = @(Get-DUPrinterMap) } catch { Write-DULog "Zuweisungen: $($_.Exception.Message)" 'WARN' }
        try { $x.Net = @((Get-DUDomainDoc -Cached -Config $cfg).Network) } catch { }
        $x }
    $printers = @($D.Inv | ForEach-Object { @($_.Printers) })
    foreach ($p in $printers) { $n = @($D.Net | Where-Object { $_.IP -and $_.IP -eq $p.IP })[0]; $p | Add-Member -NotePropertyName Supplies -NotePropertyValue $(if ($n) { $n.Supplies } else { '' }) -Force; $p | Add-Member -NotePropertyName PageCount -NotePropertyValue $(if ($n) { $n.PageCount } else { '' }) -Force }
    $drivers = @($D.Inv | ForEach-Object { @($_.Drivers) })
    $find = @(Get-DUPrinterFindings -Inventory $D.Inv -Maps $D.Maps -Network $D.Net)
    if (-not $Path) { $Path = Join-Path $cfg.Reporting.OutputPath ("Drucker_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmm')) }
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    $files = @()
    if ('Csv' -in $Format) {
        $c = { param($rows, $n) $f = Join-Path $Path "$n.csv"; @($rows) | Export-Csv -Path $f -Delimiter ';' -NoTypeInformation -Encoding UTF8; $f }
        $files += & $c ($printers | Select-Object Server, Name, ShareName, Unc, Shared, Published, Driver, Port, IP, Location, Comment, Status, Jobs, Supplies, PageCount) '01_Drucker'
        $files += & $c ($drivers | Select-Object Server, Name, Manufacturer, Version, Type, PackageAware, Environment) '02_Treiber'
        $files += & $c ($D.Maps | Select-Object Path, Default, Kind, GroupText, SystemsText, Filters, Part, Source, LinkedTo, Action) '03_Zuweisungen'
        $files += & $c $find '04_Hinweise'
    }
    if ('Html' -in $Format -or 'Pdf' -in $Format) {
        $enc = { param($t) [Net.WebUtility]::HtmlEncode([string]$t) }
        $tbl = { param($rows, $cols, $heads, $colorCol)
            $rows = @($rows | Where-Object { $_ }); if (-not $rows.Count) { return '<p class="m">keine Daten</p>' }
            $h = '<table><tr>' + (($heads | ForEach-Object { "<th>$(& $enc $_)</th>" }) -join '') + '</tr>'
            foreach ($r in $rows) { $h += '<tr>' + (($cols | ForEach-Object { $v = $r.$_; $st = ''
                if ($_ -eq $colorCol) { $st = switch ([string]$v) { 'Kritisch' { " style='background:#EF9A9A;font-weight:600'" } 'Warnung' { " style='background:#FFE082'" } 'Hinweis' { " style='background:#E3F2FD'" } default { '' } } }
                "<td$st>$(& $enc $v)</td>" }) -join '') + '</tr>' }
            $h + '</table>' }
        $html = @"
<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>Drucker</title><style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222;font-size:13px}h1{color:#1f4e79}h2{background:#1f4e79;color:#fff;padding:6px 10px;margin-top:28px}
table{border-collapse:collapse;margin:6px 0 12px}td,th{border:1px solid #ccc;padding:3px 7px;text-align:left;vertical-align:top}th{background:#eef3f8}.m{color:#777}
.kpi span{display:inline-block;padding:8px 16px;margin-right:8px;border-radius:4px;font-size:16px;font-weight:600;background:#eef3f8}
@media print{body{margin:0;font-size:10px}table{font-size:9px}tr{page-break-inside:avoid}td,span{print-color-adjust:exact;-webkit-print-color-adjust:exact}}@page{size:A4 landscape;margin:10mm}
</style></head><body><h1>Drucker</h1><p class="m">Erstellt $(Get-Date -Format 'dd.MM.yyyy HH:mm') mit DomainUpdate - Druckserver: $(& $enc ((@($D.Inv | ForEach-Object Server)) -join ', '))</p>
<p class="kpi"><span>Drucker $($printers.Count)</span><span>Treiber $($drivers.Count)</span><span>Zuweisungen $(@($D.Maps).Count)</span><span style="background:#EF9A9A">Kritisch $(@($find | Where-Object Bewertung -eq 'Kritisch').Count)</span><span style="background:#FFE082">Warnung $(@($find | Where-Object Bewertung -eq 'Warnung').Count)</span></p>
<h2>Hinweise</h2>$(& $tbl $find @('Bewertung', 'Objekt', 'Hinweis') @('Bewertung', 'Objekt', 'Hinweis') 'Bewertung')
<h2>Drucker</h2>$(& $tbl ($printers | Sort-Object Server, Name) @('Server', 'Name', 'Unc', 'Published', 'Driver', 'IP', 'Location', 'Status', 'Jobs', 'Supplies', 'PageCount') @('Server', 'Name', 'Freigabe', 'im AD', 'Treiber', 'IP', 'Standort', 'Status', 'Aufträge', 'Verbrauchsmaterial', 'Seiten'))
<h2>Druckerzuweisungen (GPOs, Bereitgestellte Drucker, Anmeldeskripte)</h2>$(& $tbl $D.Maps @('Path', 'Default', 'Kind', 'Filters', 'Part', 'Source', 'LinkedTo') @('Drucker', 'Standard', 'Art', 'Zielgruppe', 'Teil', 'Quelle', 'verknüpft mit'))
<h2>Treiber</h2>$(& $tbl ($drivers | Sort-Object Server, Name) @('Server', 'Name', 'Manufacturer', 'Version', 'Type', 'PackageAware', 'Environment') @('Server', 'Name', 'Hersteller', 'Version', 'Typ', 'paketfähig', 'Plattform'))
<p class="m"><b>Best Practices:</b> Drucker zentral auf einem Mitgliedsserver (nicht auf dem DC) freigeben und im AD veröffentlichen; Zuweisung per Gruppenrichtlinie an Sicherheitsgruppen (je Standort/Abteilung), nur auf Arbeitsplätzen; paketfähige Treiber (Typ 3 „package aware“ oder Typ 4) bzw. Treiber auf den Clients vorinstallieren; Benutzern keine Treiberinstallation erlauben; ungenutzte Treiber entfernen.</p>
</body></html>
"@
        $hf = Join-Path $Path 'Drucker.html'
        [IO.File]::WriteAllText($hf, $html, (New-Object Text.UTF8Encoding($true)))
        if ('Html' -in $Format) { $files += $hf }
        if ('Pdf' -in $Format) { $ok = $false; try { $files += (ConvertTo-DUPdf -HtmlPath $hf -PdfPath (Join-Path $Path 'Drucker.pdf')).FullName; $ok = $true } catch { Write-DULog "PDF: $($_.Exception.Message)" 'WARN' }
            if ('Html' -notin $Format) { if ($ok) { Remove-Item -LiteralPath $hf -Force -ErrorAction SilentlyContinue } else { $files += $hf } } }
    }
    Write-DULog "Druckerbericht: $($printers.Count) Drucker, $(@($find).Count) Hinweise, $(@($files).Count) Dateien in $Path" 'OK'
    if ($Open) { $h = @($files | Where-Object { $_ -like '*.html' })[0]; if (-not $h) { $h = @($files)[0] }; if ($h) { Start-Process $h } }
    Get-Item $Path
}
