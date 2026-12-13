# =============================================================================
# DomainUpdate v4.8 - Inaktive Konten (nur Vorschlag), Freigaben-Rechteprüfung, monatlicher Sicherheitsbericht.
# Inaktive Konten werden NIE selbstständig deaktiviert: nur nach Auswahl + Rückfrage (Disable-DUInactiveAccount).
# Links per Websuche geprüft (13.12.2026).
# =============================================================================

$script:DUSecDocs = @{
    InactiveUser = 'https://learn.microsoft.com/en-us/services-hub/unified/health/remediation-steps-ad/regularly-check-for-and-remove-inactive-user-accounts-in-active-directory'
    InactivePc   = 'https://devblogs.microsoft.com/scripting/active-directory-week-stale-object-cleanup-guidancepart-1/'
    Cluster      = 'https://learn.microsoft.com/en-us/archive/blogs/askds/cluster-and-stale-computer-accounts'
    ShareAccess  = 'https://learn.microsoft.com/en-us/powershell/module/smbshare/get-smbshareaccess'
    Effective    = 'https://learn.microsoft.com/en-us/training/modules/configure-manage-file-access/7-use-effective-access-feature'
    Abe          = 'https://learn.microsoft.com/en-us/windows-server/storage/dfs-namespaces/enable-access-based-enumeration-on-a-namespace'
}
$script:DUDisabledTag = 'Deaktiviert durch DomainUpdate am'

# ------------------------------ Inaktive Konten ------------------------------
function ConvertTo-DUSidString($v) { try { if ($v -is [byte[]]) { return (New-Object Security.Principal.SecurityIdentifier($v, 0)).Value } } catch { }; [string]$v }

function Get-DUInactiveFindings {
    <# Bewertet Benutzer/Computer (testbar). Ergebnis je inaktivem Konto mit Vorschlag 'Deaktivieren' oder 'Prüfen' (nie automatisch). #>
    param([object[]]$Users, [object[]]$Computers, [hashtable]$Settings, [datetime]$Now = (Get-Date), [switch]$DisabledByTool)
    if (-not $Settings) { $Settings = @{ StaleDays = 90; Exclude = @() } }
    $lim = $Now.AddDays(-[int]$Settings.StaleDays)
    $excl = @($Settings.Exclude | Where-Object { $_ } | ForEach-Object { ([string]$_).ToUpper() })
    $fd = { param($d) if ($d) { ([datetime]$d).ToString('dd.MM.yyyy') } else { 'nie' } }
    $ou = { param($dn) ((([string]$dn) -split '(?<!\\),' | Select-Object -Skip 1 | Where-Object { $_ -notmatch '^DC=' } | ForEach-Object { $_ -replace '^(OU|CN)=' }) -join ' / ') }
    $rows = @()
    foreach ($kind in 'Benutzer', 'Computer') {
        $list = if ($kind -eq 'Benutzer') { @($Users) } else { @($Computers) }
        foreach ($a in $list) {
            if (-not $a) { continue }
            $uac = [int]$a.Uac; $disabled = (($uac -band 2) -ne 0)
            $name = if ($kind -eq 'Benutzer') { [string]$a.Sam } else { [string]$a.Name }
            $sid = [string]$a.Sid
            # nie anfassen: eingebaute Konten, kritische Systemobjekte, Domänencontroller
            if ($name -eq 'krbtgt' -or $sid -match '-50[0-3]$' -or $a.Critical -eq $true -or ($uac -band 8192) -ne 0) { continue }
            if ($DisabledByTool) {
                if ($disabled -and ([string]$a.Description) -like "$($script:DUDisabledTag)*") {
                    $rows += [pscustomobject]@{ Ampel = 'Info'; Typ = $kind; Name = $name; Anzeigename = [string]$a.Display; LetzteAnmeldung = (& $fd $a.LastLogon); TageInaktiv = $(if ($a.LastLogon) { [int]($Now - [datetime]$a.LastLogon).TotalDays } else { $null }); Erstellt = (& $fd $a.Created)
                                                Beschreibung = [string]$a.Description; Ort = (& $ou $a.Dn); Vorschlag = 'Reaktivieren möglich'; Hinweis = ''; Dn = [string]$a.Dn; Doku = '' }
                }
                continue
            }
            if ($disabled) { continue }
            $act = $a.LastLogon
            if ($kind -eq 'Computer' -and $a.PwdLastSet -and (-not $act -or [datetime]$a.PwdLastSet -gt [datetime]$act)) { $act = $a.PwdLastSet }   # Computer wechseln ihr Kennwort alle 30 Tage
            $ref = if ($act) { [datetime]$act } elseif ($a.Created) { [datetime]$a.Created } else { $Now.AddYears(-10) }
            if ($ref -ge $lim) { continue }
            $warn = @()
            if ($excl -contains $name.ToUpper()) { continue }
            if ($kind -eq 'Benutzer' -and $name -match $script:DUSystemUserRx) { $warn += 'System-/Dienstkonto (Exchange, SharePoint, SBS, SQL …): vorher prüfen, ob es noch gebraucht wird' }
            $spn = @($a.Spn | Where-Object { $_ })
            if ($spn) {
                if (@($spn | Where-Object { $_ -match '(?i)MSClusterVirtualServer|MSServerCluster' })) { $warn += 'Cluster-Objekt: nicht deaktivieren (Microsoft-Hinweis)' }
                elseif ($kind -eq 'Benutzer') { $warn += "Dienstkonto mit SPN ($(@($spn)[0]))" }
            }
            if ([int]$a.AdminCount -eq 1) { $warn += 'war/ist Mitglied einer Admin-Gruppe' }
            if ($kind -eq 'Computer' -and [string]$a.OS -like '*Server*') { $warn += 'Server: vorher prüfen, ob er noch läuft (z. B. ausgeschaltete Sicherungs-/Testserver)' }
            if (-not $act) { $warn += 'hat sich noch nie angemeldet' }
            $days = [int]($Now - $ref).TotalDays
            $hard = [bool]@($warn | Where-Object { $_ -notlike 'hat sich noch nie*' })
            $rows += [pscustomobject]@{ Ampel = $(if ($hard) { 'Info' } else { 'Gelb' }); Typ = $kind; Name = $name; Anzeigename = [string]$a.Display; LetzteAnmeldung = (& $fd $act); TageInaktiv = $days; Erstellt = (& $fd $a.Created)
                                        Beschreibung = [string]$a.Description; Ort = (& $ou $a.Dn); Vorschlag = $(if ($hard) { 'Prüfen' } else { 'Deaktivieren' }); Hinweis = ($warn -join '; '); Dn = [string]$a.Dn
                                        Doku = $(if (@($warn | Where-Object { $_ -like 'Cluster*' })) { $script:DUSecDocs.Cluster } elseif ($kind -eq 'Benutzer') { $script:DUSecDocs.InactiveUser } else { $script:DUSecDocs.InactivePc }) }
        }
    }
    $rows | Sort-Object Typ, @{ e = { if ($_.Vorschlag -eq 'Deaktivieren') { 0 } else { 1 } } }, @{ e = { -[int]$_.TageInaktiv } }
}
function Get-DUInactiveAccount {
    <#
    .SYNOPSIS  Vorschlagsliste inaktiver Benutzer- und Computerkonten (ohne Anmeldung seit AdHealth.StaleDays, Standard 90 Tage). Ändert NICHTS.
               Deaktivieren nur gezielt mit Disable-DUInactiveAccount (Auswahl + Rückfrage + Sicherung).
    .PARAMETER Days            abweichender Zeitraum in Tagen
    .PARAMETER DisabledByTool  von DomainUpdate deaktivierte Konten anzeigen (zum Reaktivieren)
    .EXAMPLE   Get-DUInactiveAccount | Format-Table Vorschlag, Typ, Name, LetzteAnmeldung, TageInaktiv, Hinweis -AutoSize
    #>
    [CmdletBinding()] param([int]$Days, [switch]$DisabledByTool, [string]$ConfigPath, [hashtable]$Config, [object[]]$Users, [object[]]$Computers, [datetime]$Now = (Get-Date))
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath; $set = Get-DUAdHealthSettings $cfg
    if ($Days -gt 0) { $set.StaleDays = $Days }
    if (-not $Users -and -not $Computers) {
        $ctx = Get-DUAdContext
        $Users = @(Search-DUAd -Base $ctx.Dn -Filter '(&(objectCategory=person)(objectClass=user))' -Props 'sAMAccountName', 'displayName', 'distinguishedName', 'userAccountControl', 'lastLogonTimestamp', 'pwdLastSet', 'whenCreated', 'description', 'servicePrincipalName', 'adminCount', 'isCriticalSystemObject', 'objectSid' | ForEach-Object {
            [pscustomobject]@{ Sam = [string]$_.sAMAccountName; Display = [string]$_.displayName; Dn = [string]$_.distinguishedName; Uac = [int]$_.userAccountControl; LastLogon = ConvertFrom-DUFileTime $_.lastLogonTimestamp; PwdLastSet = ConvertFrom-DUFileTime $_.pwdLastSet
                               Created = $_.whenCreated; Description = [string](@($_.description)[0]); Spn = @($_.servicePrincipalName); AdminCount = $_.adminCount; Critical = ([string]$_.isCriticalSystemObject -eq 'True'); Sid = (ConvertTo-DUSidString $_.objectSid) } })
        $Computers = @(Search-DUAd -Base $ctx.Dn -Filter '(objectCategory=computer)' -Props 'name', 'distinguishedName', 'userAccountControl', 'lastLogonTimestamp', 'pwdLastSet', 'whenCreated', 'description', 'operatingSystem', 'servicePrincipalName', 'isCriticalSystemObject' | ForEach-Object {
            [pscustomobject]@{ Name = [string]$_.name; Display = ''; Dn = [string]$_.distinguishedName; Uac = [int]$_.userAccountControl; LastLogon = ConvertFrom-DUFileTime $_.lastLogonTimestamp; PwdLastSet = ConvertFrom-DUFileTime $_.pwdLastSet
                               Created = $_.whenCreated; Description = [string](@($_.description)[0]); OS = [string]$_.operatingSystem; Spn = @($_.servicePrincipalName); Critical = ([string]$_.isCriticalSystemObject -eq 'True'); Sid = '' } })
    }
    $r = @(Get-DUInactiveFindings -Users $Users -Computers $Computers -Settings $set -Now $Now -DisabledByTool:$DisabledByTool)
    if (-not $DisabledByTool) { Write-DULog "Inaktive Konten (> $($set.StaleDays) Tage): $(@($r | Where-Object Typ -eq 'Benutzer').Count) Benutzer, $(@($r | Where-Object Typ -eq 'Computer').Count) Computer - nur Vorschlag, nichts geändert." }
    $r
}
function Disable-DUInactiveAccount {
    <#
    .SYNOPSIS  Deaktiviert GENAU die angegebenen Konten (nicht löschen): Sicherung, Vermerk in der Beschreibung, optional Verschieben nach AdHealth.DisabledOu.
               Eingebaute Konten, kritische Systemobjekte und Domänencontroller werden abgelehnt. Rückgängig: Enable-DUInactiveAccount.
    .EXAMPLE   Disable-DUInactiveAccount -DistinguishedName 'CN=Alt User,OU=Benutzer,DC=contoso,DC=local' -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory, ValueFromPipelineByPropertyName)][Alias('Dn')][string[]]$DistinguishedName, [switch]$NoMove, [string]$ConfigPath, [hashtable]$Config)
    begin { $all = @() }
    process { $all += @($DistinguishedName | Where-Object { $_ }) }
    end {
        $cfg = Get-DUConfigOrDefault $Config $ConfigPath; $set = Get-DUAdHealthSettings $cfg
        $all = @($all | Sort-Object -Unique)
        if (-not $all) { throw 'Keine Konten angegeben. Inaktive Konten werden nie pauschal deaktiviert - bitte gezielt auswählen.' }
        $ok = @(); $res = @()
        foreach ($dn in $all) {
            $e = [adsi]"LDAP://$dn"
            if (-not $e.Properties['distinguishedName'].Count) { $res += [pscustomobject]@{ Dn = $dn; Ergebnis = 'nicht gefunden' }; continue }
            $uac = [int]$e.Properties['userAccountControl'][0]; $sam = [string]$e.Properties['sAMAccountName'][0]
            $sid = ConvertTo-DUSidString $e.Properties['objectSid'][0]
            if ($sam -eq 'krbtgt' -or $sid -match '-50[0-3]$' -or [string]$e.Properties['isCriticalSystemObject'][0] -eq 'True' -or ($uac -band 8192) -ne 0) { $res += [pscustomobject]@{ Dn = $dn; Ergebnis = 'abgelehnt (eingebautes Konto, Systemobjekt oder Domänencontroller)' }; continue }
            $ok += $dn
        }
        if ($ok -and $PSCmdlet.ShouldProcess(($ok -join "`n"), "$($ok.Count) Konto/Konten deaktivieren$(if ($set.DisabledOu -and -not $NoMove) { " und nach $($set.DisabledOu) verschieben" })", 'Inaktive Konten')) {
            $snap = @($ok | ForEach-Object { $x = [adsi]"LDAP://$_"; [pscustomobject]@{ Dn = $_; sAMAccountName = [string]$x.Properties['sAMAccountName'][0]; userAccountControl = [int]$x.Properties['userAccountControl'][0]; description = [string]$x.Properties['description'][0] } })
            $bk = Save-DUAdSnapshot -Name 'Inactive_Disable' -Object $snap -Config $cfg
            foreach ($dn in $ok) {
                try {
                    $e = [adsi]"LDAP://$dn"
                    $e.Properties['userAccountControl'].Value = ([int]$e.Properties['userAccountControl'][0]) -bor 2
                    $d = ("$($script:DUDisabledTag) $(Get-Date -Format 'dd.MM.yyyy') (inaktiv). $([string]$e.Properties['description'][0])").Trim()
                    $e.Properties['description'].Value = $d.Substring(0, [math]::Min(1024, $d.Length)); $e.CommitChanges()
                    $msg = 'deaktiviert'
                    if ($set.DisabledOu -and -not $NoMove) { $e.MoveTo([adsi]"LDAP://$($set.DisabledOu)"); $msg += ", verschoben nach $($set.DisabledOu)" }
                    Write-DULog "Inaktives Konto $dn : $msg" 'OK'
                    $res += [pscustomobject]@{ Dn = $dn; Ergebnis = $msg; Sicherung = $bk }
                } catch { Write-DULog "Inaktives Konto $dn : FEHLER $($_.Exception.Message)" 'ERROR'; $res += [pscustomobject]@{ Dn = $dn; Ergebnis = "FEHLER: $($_.Exception.Message)"; Sicherung = $bk } }
            }
        }
        $res
    }
}
function Enable-DUInactiveAccount {
    <#
    .SYNOPSIS  Reaktiviert von DomainUpdate deaktivierte Konten: Vermerk aus der Beschreibung entfernen, aktivieren, auf Wunsch zurück in die ursprüngliche OU (aus der Sicherung).
    .EXAMPLE   Get-DUInactiveAccount -DisabledByTool | Where-Object Name -eq 'alt.user' | Enable-DUInactiveAccount
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param([Parameter(Mandatory, ValueFromPipelineByPropertyName)][Alias('Dn')][string[]]$DistinguishedName, [switch]$MoveBack, [string]$ConfigPath, [hashtable]$Config)
    begin { $all = @() }
    process { $all += @($DistinguishedName | Where-Object { $_ }) }
    end {
        $cfg = Get-DUConfigOrDefault $Config $ConfigPath
        $orig = @{}
        if ($MoveBack) {
            $bd = Join-Path (Get-DUVulnCacheDir $cfg) 'AdBackup'
            foreach ($f in @(Get-ChildItem -Path $bd -Filter 'Inactive_Disable.json' -Recurse -ErrorAction SilentlyContinue | Sort-Object FullName)) {
                foreach ($o in @(Read-DUJsonArray -Path $f.FullName)) { if ($o.sAMAccountName) { $orig[[string]$o.sAMAccountName] = [string]$o.Dn } }
            }
        }
        foreach ($dn in @($all | Sort-Object -Unique)) {
            if (-not $PSCmdlet.ShouldProcess($dn, 'Konto reaktivieren')) { continue }
            try {
                $e = [adsi]"LDAP://$dn"; $sam = [string]$e.Properties['sAMAccountName'][0]
                $e.Properties['userAccountControl'].Value = ([int]$e.Properties['userAccountControl'][0]) -band (-bnot 2)
                $d = [string]$e.Properties['description'][0]
                $d2 = ($d -replace "^$([regex]::Escape($script:DUDisabledTag)) \d{2}\.\d{2}\.\d{4} \(inaktiv\)\.\s*", '').Trim()
                if ($d2) { $e.Properties['description'].Value = $d2 } elseif ($d) { $e.Properties['description'].Clear() }
                $e.CommitChanges(); $msg = 'reaktiviert'
                if ($MoveBack -and $orig[$sam]) {
                    $parent = (([string]$orig[$sam]) -split '(?<!\\),', 2)[1]
                    $cur = (([string]$dn) -split '(?<!\\),', 2)[1]
                    if ($parent -and $parent -ne $cur) { $e.MoveTo([adsi]"LDAP://$parent"); $msg += ", zurück nach $parent" }
                }
                Write-DULog "Konto $dn : $msg" 'OK'; [pscustomobject]@{ Dn = $dn; Ergebnis = $msg }
            } catch { [pscustomobject]@{ Dn = $dn; Ergebnis = "FEHLER: $($_.Exception.Message)" } }
        }
    }
}

# ------------------------------ Freigaben-Rechte ------------------------------
$script:ShareAccessBlock = {
    $out = @()
    if (-not (Get-Command Get-SmbShare -ErrorAction SilentlyContinue)) { return $out }
    $isDc = $false; try { $isDc = ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4) } catch { }
    foreach ($s in @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { [string]$_.ShareType -eq 'FileSystemDirectory' -and $_.Path -and $_.Name -notmatch '^([A-Za-z]|ADMIN|IPC)\$$' })) {
        $sa = @()
        foreach ($a in @(Get-SmbShareAccess -Name $s.Name -ErrorAction SilentlyContinue)) {
            $sid = ''; try { $sid = (New-Object Security.Principal.NTAccount([string]$a.AccountName)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
            $sa += [pscustomobject]@{ Account = [string]$a.AccountName; Sid = $sid; Type = [string]$a.AccessControlType; Right = [string]$a.AccessRight }
        }
        $na = @(); $err = ''
        try {
            $acl = Get-Acl -LiteralPath $s.Path -ErrorAction Stop
            foreach ($r in @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))) {
                $nm = ''; try { $nm = $r.IdentityReference.Translate([Security.Principal.NTAccount]).Value } catch { $nm = $r.IdentityReference.Value }
                $na += [pscustomobject]@{ Account = $nm; Sid = $r.IdentityReference.Value; Type = [string]$r.AccessControlType; Mask = [int64][int]$r.FileSystemRights; Rights = [string]$r.FileSystemRights; Inherited = [bool]$r.IsInherited; Scope = "$($r.InheritanceFlags)" }
            }
        } catch { $err = $_.Exception.Message }
        $out += [pscustomobject]@{ Server = $env:COMPUTERNAME; Share = [string]$s.Name; Path = [string]$s.Path; Description = [string]$s.Description; Abe = [string]$s.FolderEnumerationMode; Encrypt = [bool]$s.EncryptData; IsDc = $isDc; ShareAcl = $sa; NtfsAcl = $na; Error = $err }
    }
    $out
}
function Get-DUBroadSidName([string]$Sid) {
    switch -Regex ($Sid) {
        '^S-1-1-0$' { 'Jeder'; break }
        '^S-1-5-7$' { 'Anonym'; break }
        '^S-1-5-32-546$' { 'Gäste'; break }
        '^S-1-5-21-.*-514$' { 'Domänen-Gäste'; break }
        '^S-1-5-11$' { 'Authentifizierte Benutzer'; break }
        '^S-1-5-32-545$' { 'Benutzer (lokal)'; break }
        '^S-1-5-21-.*-513$' { 'Domänen-Benutzer'; break }
        '^S-1-5-21-.*-515$' { 'Domänencomputer'; break }
        default { '' }
    }
}
function Get-DUShareFindings {
    <# Bewertet Freigaben (testbar). Rot = Jeder/Anonym/Gäste können schreiben, Gelb = alle Domänenbenutzer können schreiben/löschen oder Vollzugriff. #>
    param([object[]]$Data, [hashtable]$Settings)
    if (-not $Settings) { $Settings = @{ ShareExclude = @() } }
    $excl = @($Settings.ShareExclude | Where-Object { $_ } | ForEach-Object { ([string]$_).ToUpper() })
    # Schreiben/Löschen/Rechte ändern; "Ordner anlegen" (AppendData) allein zählt nicht (Basisordner-Stamm nach Microsoft)
    $wMask = 2 + 64 + 65536 + 262144 + 524288 + 268435456 + 1073741824
    $fcMask = 262144
    foreach ($d in @($Data)) {
        $srv = ([string]$d.Server).ToUpper()
        $R = { param($id, $amp, $check, $val, $rec, $doc, $scr) [pscustomobject]@{ Server = $srv; Freigabe = [string]$d.Share; Pfad = [string]$d.Path; Id = $id; Ampel = $amp; Pruefung = $check; Wert = [string]$val; Empfehlung = [string]$rec; Doku = [string]$doc; Skript = [string]$scr } }
        if ($d.ServerError) { & $R 'F00' 'Gelb' 'Erreichbarkeit' $d.ServerError 'WinRM prüfen.' '' ''; continue }
        if ($excl -contains "$srv\$(([string]$d.Share).ToUpper())" -or $excl -contains ([string]$d.Share).ToUpper()) { continue }
        $default = ($d.IsDc -and [string]$d.Share -in 'SYSVOL', 'NETLOGON')
        if ($d.Error) { & $R 'F05' 'Gelb' 'NTFS-Rechte lesbar' $d.Error 'Rechte des Ordners prüfen (Zugriff verweigert?).' '' ''; continue }
        $shareW = @{}; foreach ($a in @($d.ShareAcl | Where-Object { $_.Type -eq 'Allow' -and $_.Right -in 'Full', 'Change' })) { $n = Get-DUBroadSidName $a.Sid; if ($n) { $shareW[$n] = $a.Right } }
        $ntfsW = @{}; $ntfsFc = @{}
        foreach ($a in @($d.NtfsAcl | Where-Object { $_.Type -eq 'Allow' })) {
            $n = Get-DUBroadSidName $a.Sid; if (-not $n) { continue }
            $m = [int64]$a.Mask; if ($m -lt 0) { $m += 4294967296 }
            if (($m -band $wMask) -ne 0) { $ntfsW[$n] = [string]$a.Rights }
            if (($m -band $fcMask) -ne 0 -or ($m -band 268435456) -ne 0) { $ntfsFc[$n] = $true }
        }
        # wirksam = NTFS-Recht und auf Freigabeebene Ändern/Vollzugriff für dieselbe oder eine umfassendere Gruppe
        $shareOk = { param($n) $shareW.ContainsKey($n) -or $shareW.ContainsKey('Jeder') -or ($n -in 'Domänen-Benutzer', 'Benutzer (lokal)', 'Domänencomputer' -and $shareW.ContainsKey('Authentifizierte Benutzer')) }
        $eff = @(foreach ($n in @($ntfsW.Keys)) { if (& $shareOk $n) { $n } })
        $bad = @($eff | Where-Object { $_ -in 'Jeder', 'Anonym', 'Gäste', 'Domänen-Gäste' })
        $wide = @($eff | Where-Object { $_ -notin 'Jeder', 'Anonym', 'Gäste', 'Domänen-Gäste' })
        $p = [string]$d.Path
        $scr = "# Freigabe $($d.Share) auf $srv ($p) - fertiges Skript, vor dem Ausführen prüfen! Auf $srv als Administrator ausführen.`r`n" +
               "# 1) Sicherung der NTFS-Rechte (Rückgängig: icacls `"$(Split-Path $p -Parent)`" /restore `"<Datei>`")`r`n" +
               "icacls `"$p`" /save `"`$env:TEMP\Rechte_$($d.Share -replace '[^\w]', '_')_$(Get-Date -Format yyyyMMdd).txt`" /c`r`n" +
               "# 2) Gezielte Gruppe mit Ändern-Recht berechtigen (Gruppenname anpassen!)`r`n" +
               "# icacls `"$p`" /grant `"DOMÄNE\Gruppe-$($d.Share):(OI)(CI)M`"`r`n" +
               "# 3) Breite Schreibrechte entfernen (nur explizite Einträge; geerbte am übergeordneten Ordner ändern)`r`n" +
               ((@($eff | ForEach-Object { $n = $_; $s = @($d.NtfsAcl | Where-Object { (Get-DUBroadSidName $_.Sid) -eq $n })[0].Sid; "# icacls `"$p`" /remove:g `"*$s`"   # $n" })) -join "`r`n") + "`r`n" +
               "# 4) Freigaberecht: Microsoft empfiehlt, auf Freigabeebene breit (z. B. Authentifizierte Benutzer: Ändern) und über NTFS gezielt zu berechtigen.`r`n" +
               "# Revoke-SmbShareAccess -Name '$($d.Share)' -AccountName 'Jeder' -Force; Grant-SmbShareAccess -Name '$($d.Share)' -AccountName 'NT AUTHORITY\Authenticated Users' -AccessRight Change -Force`r`n"
        if ($default) { & $R 'F01' 'Grün' 'Schreibrechte' 'Standardfreigabe des Domänencontrollers (SYSVOL/NETLOGON)' '' $script:DUSecDocs.ShareAccess ''; continue }
        if ($bad) { & $R 'F01' 'Rot' 'Schreibrechte für Jeder/Anonym/Gäste' "wirksam schreiben/löschen: $($bad -join ', ') (NTFS: $((@($bad | ForEach-Object { "$_ = $($ntfsW[$_])" })) -join '; '))" 'Jeder (auch nicht angemeldete Gäste) kann Dateien ändern/löschen - Ransomware-Risiko. Schreibrechte nur für eine passende Gruppe vergeben.' $script:DUSecDocs.Effective $scr }
        elseif ($wide) { & $R 'F01' 'Gelb' 'Schreibrechte für alle Benutzer' "wirksam schreiben/löschen: $($wide -join ', ') (NTFS: $((@($wide | ForEach-Object { "$_ = $($ntfsW[$_])" })) -join '; '))" 'Alle Domänenbenutzer können hier ändern und löschen. Wenn gewollt (z. B. Austausch-Ordner): AdHealth.ShareExclude eintragen; sonst Gruppe je Abteilung berechtigen.' $script:DUSecDocs.Effective $scr }
        else { & $R 'F01' 'Grün' 'Schreibrechte' 'keine breiten Schreibrechte' '' '' '' }
        $fcG = @(foreach ($n in @($ntfsFc.Keys)) { if (& $shareOk $n) { $n } })
        if ($fcG) { & $R 'F02' 'Gelb' 'Vollzugriff/Rechte ändern für breite Gruppe' "NTFS Vollzugriff bzw. Berechtigungen ändern: $($fcG -join ', ')" 'Vollzugriff erlaubt das Ändern der Berechtigungen und Besitzübernahme - "Ändern" genügt für normale Benutzer.' $script:DUSecDocs.Effective $scr }
        $sj = @($d.ShareAcl | Where-Object { $_.Type -eq 'Allow' -and $_.Right -eq 'Full' -and (Get-DUBroadSidName $_.Sid) -eq 'Jeder' })
        if ($sj -and -not $bad) { & $R 'F03' 'Info' 'Freigaberecht Jeder: Vollzugriff' 'Schutz hängt allein an den NTFS-Rechten' 'In Ordnung, solange NTFS gezielt berechtigt. Besser: Authentifizierte Benutzer statt Jeder auf Freigabeebene.' $script:DUSecDocs.ShareAccess '' }
        if ([string]$d.Abe -ne 'AccessBased' -and -not $d.Share.EndsWith('$')) { & $R 'F04' 'Info' 'Zugriffsbasierte Aufzählung (ABE)' 'aus' 'Optional einschalten: Benutzer sehen nur Ordner, auf die sie Zugriff haben (Set-SmbShare -Name ... -FolderEnumerationMode AccessBased).' $script:DUSecDocs.Abe '' }
    }
}
function Get-DUShareAccess {
    <#
    .SYNOPSIS  Freigaben-Rechteprüfung aller Server per WinRM: Freigabe- und NTFS-Rechte am Freigabestamm, wirksame Schreibrechte für Jeder/Anonym/Gäste (Rot) bzw. alle Benutzer (Gelb), Vollzugriff, ABE. Nur lesen; je Fund ein fertiges Skript (Skript-Spalte).
    .EXAMPLE   Get-DUShareAccess | Where-Object Ampel -in 'Rot','Gelb' | Format-Table Ampel, Server, Freigabe, Pruefung, Wert -AutoSize -Wrap
    #>
    [CmdletBinding()] param([string[]]$ComputerName, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential, [object[]]$Data)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $set = @{ ShareExclude = @() }; if ($cfg -and $cfg.AdHealth -and $cfg.AdHealth.ShareExclude) { $set.ShareExclude = @($cfg.AdHealth.ShareExclude) }
    if (-not $Data) {
        if (-not $ComputerName) {
            $ctx = Get-DUAdContext
            $ComputerName = @(Search-DUAd -Base $ctx.Dn -Filter '(&(objectCategory=computer)(operatingSystem=*Server*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))' -Props 'dNSHostName', 'name' | ForEach-Object { if ($_.dNSHostName) { [string]$_.dNSHostName } else { [string]$_.name } } | Where-Object { $_ } | Sort-Object -Unique)
        }
        Write-DULog "Freigaben: $(@($ComputerName).Count) Server per WinRM …"
        $Data = @(foreach ($r in @(Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:ShareAccessBlock -Credential $Credential)) {
            if ($r.Ok) { @($r.Data) } else { [pscustomobject]@{ Server = ($r.ComputerName -split '\.')[0]; Share = '-'; ServerError = [string]$r.Error } } })
    }
    $f = @(Get-DUShareFindings -Data $Data -Settings $set)
    Write-DULog ("Freigaben: {0} Rot, {1} Gelb" -f @($f | Where-Object Ampel -eq 'Rot').Count, @($f | Where-Object Ampel -eq 'Gelb').Count)
    $f | Sort-Object @{ e = { @{ Rot = 0; Gelb = 1; Info = 2; 'Grün' = 3 }[$_.Ampel] } }, Server, Freigabe
}

# ------------------------------ Monatlicher Sicherheitsbericht ------------------------------
function ConvertTo-DUSecRow([string]$Area, [object[]]$Rows) {
    foreach ($r in @($Rows)) {
        if (-not $r -or -not $r.Ampel) { continue }
        $obj = @($r.Computer, $r.Geraet, $r.Freigabe, $r.Quelle, $r.Objekt, $r.Name, $r.Server | Where-Object { $_ })[0]
        if ($r.Freigabe -and $r.Server) { $obj = "\\$($r.Server)\$($r.Freigabe)" }
        $chk = @($r.Pruefung, $r.Vorschlag, $r.Prioritaet, $(if ($r.PSObject.Properties['Gruende']) { 'Sicherheitsampel' }) | Where-Object { $_ })[0]
        $val = @($r.Wert, $r.Hinweis, $(if ($r.PSObject.Properties['Gruende']) { @($r.Gruende) -join '; ' }), $(if ($r.Ablauf) { "Ablauf $($r.Ablauf) ($($r.Tage) Tage)" }), $(if ($r.LetzteAnmeldung) { "letzte Anmeldung $($r.LetzteAnmeldung) ($($r.TageInaktiv) Tage)" }), $(if ($r.Anzahl) { "$($r.Anzahl) PCs: $($r.Computer)$(if ($r.KEV) { ", KEV $($r.KEV)" })" }) | Where-Object { $_ })[0]
        [pscustomobject]@{ Bereich = $Area; Ampel = [string]$r.Ampel; Objekt = [string]$obj; Pruefung = [string]$chk; Wert = [string]$val; Empfehlung = [string]$r.Empfehlung; Doku = [string]$r.Doku }
    }
}
function Export-DUMonthlySecurityReport {
    <#
    .SYNOPSIS  Sicherheitsbericht (z. B. monatlich): AD-Hygiene, inaktive Konten, Freigaben, offene Updates (KEV/EPSS), Zertifikate, Datensicherung
               und - falls vorhanden - die letzten Geräte-, Drucker- und Netzwerkgeräte-Prüfungen. HTML + CSV, mit -Send per Mail/Teams. Ändert nichts.
    .EXAMPLE   Export-DUMonthlySecurityReport -Send
    #>
    [CmdletBinding()] param([switch]$Send, [string[]]$MailTo, [string]$Path, [switch]$Open, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential, [hashtable]$Sources)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    if (-not $Sources) {
        $Sources = [ordered]@{}
        $run = { param($n, $sb) try { $Sources[$n] = @(& $sb) } catch { Write-DULog "Sicherheitsbericht $n : $($_.Exception.Message)" 'WARN'; $Sources[$n] = @([pscustomobject]@{ Ampel = 'Gelb'; Objekt = '-'; Pruefung = 'nicht geprüft'; Wert = $_.Exception.Message }) } }
        & $run 'AD-Hygiene' { Get-DUAdHealth -Config $cfg -Credential $Credential }
        & $run 'Inaktive Konten' { Get-DUInactiveAccount -Config $cfg }
        & $run 'Freigaben' { Get-DUShareAccess -Config $cfg -Credential $Credential }
        & $run 'Offene Updates' { Get-DUVulnOverview -Config $cfg }
        & $run 'Zertifikate' { Get-DUCertificateHealth -Config $cfg -Credential $Credential }
        & $run 'Datensicherung' { Get-DUBackupHealth -Config $cfg -Credential $Credential }
        try { $x = @(Get-DUSecurityStatus -All -Config $cfg -Credential $Credential); if ($x) { $Sources['Sicherheitsampel Rechner'] = $x } } catch { Write-DULog "Sicherheitsbericht Sicherheitsampel: $($_.Exception.Message)" 'WARN' }
        foreach ($c in @(@('Geräte-Hygiene (letzte Prüfung)', 'Get-DUDeviceHealth'), @('Druckerhygiene (letzte Prüfung)', 'Get-DUPrinterHealth'), @('Netzwerkgeräte (letzte Prüfung)', 'Get-DUNetDeviceHealth'))) {
            try { $x = @(& $c[1] -Cached -Config $cfg); if ($x) { $Sources[$c[0]] = $x } } catch { }
        }
    }
    $rows = @(foreach ($k in @($Sources.Keys)) { ConvertTo-DUSecRow $k $Sources[$k] })
    $sum = @(foreach ($k in @($Sources.Keys)) { $g = @($rows | Where-Object Bereich -eq $k)
        [pscustomobject]@{ Bereich = $k; Rot = @($g | Where-Object Ampel -eq 'Rot').Count; Gelb = @($g | Where-Object Ampel -eq 'Gelb').Count; Geprueft = $g.Count } })
    $iss = @($rows | Where-Object { $_.Ampel -in 'Rot', 'Gelb' } | Sort-Object Bereich, @{ e = { if ($_.Ampel -eq 'Rot') { 0 } else { 1 } } })
    if (-not $Path) { $Path = Join-Path $cfg.Reporting.OutputPath ("Sicherheitsbericht_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmm')) }
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    $rows | Export-Csv (Join-Path $Path 'Sicherheitsbericht.csv') -Delimiter ';' -NoTypeInformation -Encoding UTF8
    $enc = { param($t) [Net.WebUtility]::HtmlEncode([string]$t) }
    $col = @{ Rot = '#EF9A9A'; Gelb = '#FFE082'; 'Grün' = '#A5D6A7'; Info = '#E3F2FD' }
    $sumHtml = (@($sum | ForEach-Object { "<tr><td>$(& $enc $_.Bereich)</td><td style='background:$(if ($_.Rot) { $col.Rot } else { $col['Grün'] })'>$($_.Rot)</td><td style='background:$(if ($_.Gelb) { $col.Gelb } else { '#fff' })'>$($_.Gelb)</td><td>$($_.Geprueft)</td></tr>" })) -join ''
    $det = (@($iss | Group-Object Bereich | ForEach-Object { "<h2>$(& $enc $_.Name) ($($_.Count))</h2><table><tr><th>Status</th><th>Objekt</th><th>Prüfung</th><th>Ergebnis</th><th>Empfehlung</th></tr>" +
        ((@($_.Group | ForEach-Object { "<tr><td style='background:$($col[$_.Ampel]);font-weight:600'>$($_.Ampel)</td><td>$(& $enc $_.Objekt)</td><td>$(& $enc $_.Pruefung)</td><td>$(& $enc $_.Wert)</td><td>$(& $enc $_.Empfehlung)$(if ($_.Doku) { " <a href='$(& $enc $_.Doku)'>Anleitung</a>" })</td></tr>" })) -join '') + '</table>' })) -join "`n"
    $html = @"
<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>Sicherheitsbericht</title><style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222;font-size:13px}h1{color:#1f4e79}h2{background:#1f4e79;color:#fff;padding:6px 10px;margin-top:26px;font-size:15px}
table{border-collapse:collapse;margin:6px 0 12px;width:100%}td,th{border:1px solid #ccc;padding:4px 7px;text-align:left;vertical-align:top}th{background:#eef3f8}.m{color:#777;font-size:11px}
</style></head><body><h1>Sicherheitsbericht $((Get-Date).ToString('MMMM yyyy', [Globalization.CultureInfo]'de-DE'))</h1><p class="m">Erstellt $(Get-Date -Format 'dd.MM.yyyy HH:mm') mit DomainUpdate - nur gelesen, nichts geändert. Inaktive Konten sind Vorschläge und werden nicht automatisch deaktiviert.</p>
<table style="width:auto"><tr><th>Bereich</th><th>Rot</th><th>Gelb</th><th>Einträge</th></tr>$sumHtml</table>
$(if ($iss) { $det } else { '<p>Keine Auffälligkeiten.</p>' })
</body></html>
"@
    $hf = Join-Path $Path 'Sicherheitsbericht.html'
    [IO.File]::WriteAllText($hf, $html, (New-Object Text.UTF8Encoding($true)))
    Write-DULog "Sicherheitsbericht: $hf ($(@($iss | Where-Object Ampel -eq 'Rot').Count) Rot, $(@($iss | Where-Object Ampel -eq 'Gelb').Count) Gelb)" 'OK'
    if ($Send) {
        $lines = @($sum | ForEach-Object { "$($_.Bereich): $($_.Rot) Rot, $($_.Gelb) Gelb" })
        $p = @{ Title = "DomainUpdate: Sicherheitsbericht $(Get-Date -Format 'MM/yyyy')"; Lines = $lines; Attachments = @($hf); Config = $cfg }; if ($MailTo) { $p.MailTo = $MailTo }
        try { Send-DUMessage @p } catch { Write-DULog "Versand Sicherheitsbericht: $($_.Exception.Message)" 'WARN' }
    }
    if ($Open) { Start-Process $hf }
    Get-Item -LiteralPath $Path
}
function Register-DUSecurityReportSchedule {
    <#
    .SYNOPSIS  Geplanter Task 'DomainUpdate-Sicherheitsbericht': monatlich am Tag X (Standard 1.) um 07:00, Bericht per Mail/Teams.
               Konto: -Credential (Adminrechte auf den Servern) oder -GmsaAccount. Entfernen: Unregister-DUSecurityReportSchedule.
    .EXAMPLE   Register-DUSecurityReportSchedule -DayOfMonth 1 -Time 07:00 -GmsaAccount 'CONTOSO\gmsa-update$' -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([ValidateRange(1, 28)][int]$DayOfMonth = 1, [string]$Time = '07:00', [string[]]$MailTo, [pscredential]$Credential, [string]$GmsaAccount, [string]$ConfigPath)
    if (-not $Credential -and -not $GmsaAccount) { throw 'Bitte -Credential (Konto mit Adminrechten auf den Servern) oder -GmsaAccount angeben.' }
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $psd = Join-Path $script:ModuleRoot 'DomainUpdate.psd1'
    $mt = if ($MailTo) { " -MailTo '$($MailTo -join "','")'" } else { '' }
    $cmd = "if ((Get-Date).Day -eq $DayOfMonth) { Import-Module '$psd'; Export-DUMonthlySecurityReport -Send -ConfigPath '$($cfg._ConfigPath)'$mt | Out-Null }"
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -Command `"$cmd`""
    $trg = New-ScheduledTaskTrigger -Daily -At $Time   # monatlich = täglicher Trigger, läuft nur am gewählten Tag
    $set = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 4)
    $tn = 'DomainUpdate-Sicherheitsbericht'
    if (-not $PSCmdlet.ShouldProcess("\DomainUpdate\$tn", "Monatlich am $DayOfMonth. um $Time einrichten$(if ($MailTo) { ", Mail an $($MailTo -join ', ')" })")) { return }
    if ($GmsaAccount) { Register-ScheduledTask -TaskName $tn -TaskPath '\DomainUpdate\' -Action $act -Trigger $trg -Settings $set -Principal (New-ScheduledTaskPrincipal -UserId $GmsaAccount -LogonType Password -RunLevel Highest) -Force | Out-Null }
    else { Register-ScheduledTask -TaskName $tn -TaskPath '\DomainUpdate\' -Action $act -Trigger $trg -Settings $set -RunLevel Highest -User $Credential.UserName -Password $Credential.GetNetworkCredential().Password -Force | Out-Null }
    Write-DULog "Task \DomainUpdate\$tn eingerichtet: monatlich am $DayOfMonth. um $Time" 'OK'
}
function Unregister-DUSecurityReportSchedule {
    [CmdletBinding(SupportsShouldProcess)] param()
    if (-not $PSCmdlet.ShouldProcess('\DomainUpdate\DomainUpdate-Sicherheitsbericht', 'Task entfernen')) { return }
    Unregister-ScheduledTask -TaskName 'DomainUpdate-Sicherheitsbericht' -TaskPath '\DomainUpdate\' -Confirm:$false -ErrorAction SilentlyContinue
    Write-DULog 'Task DomainUpdate-Sicherheitsbericht entfernt.' 'OK'
}
