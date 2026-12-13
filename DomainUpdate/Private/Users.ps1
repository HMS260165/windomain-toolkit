# =============================================================================
# DomainUpdate v3.8 - Benutzer und Gruppen anlegen/kopieren, persönliche Laufwerke (Basisordner), Ordnerumleitung
# Lesen ohne RSAT (ADSI), Ändern mit RSAT ActiveDirectory. Jede Änderung: Vorschau (-WhatIf), Rückfrage, Sicherung (JSON).
# =============================================================================

function Save-DUAdSnapshot {
    # Sicherung vor Änderungen: Objekt(e) als JSON nach Cache\AdBackup\<Zeit>
    param([string]$Name, $Object, [hashtable]$Config)
    $d = Join-Path (Join-Path (Get-DUVulnCacheDir $Config) 'AdBackup') (Get-Date -Format 'yyyyMMdd_HHmmss')
    New-Item -ItemType Directory -Path $d -Force | Out-Null
    $f = Join-Path $d "$($Name -replace '[^\w\-]', '_').json"
    $Object | ConvertTo-Json -Depth 4 | Set-Content -Path $f -Encoding UTF8
    $f
}
function New-DUPassword([int]$Length = 16) {
    $sets = @('ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!$%&()=?+#-_.:')
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $pick = { param($s) $b = New-Object byte[] 4; $rng.GetBytes($b); $s[[BitConverter]::ToUInt32($b, 0) % $s.Length] }
    $c = @(foreach ($s in $sets) { & $pick $s }) + @(1..($Length - 4) | ForEach-Object { & $pick ($sets -join '') })
    -join ($c | Sort-Object { $b = New-Object byte[] 4; $rng.GetBytes($b); [BitConverter]::ToUInt32($b, 0) })
}
function ConvertTo-DUSamName([string]$Given, [string]$Sur, [string]$Pattern = '{g}.{s}') {
    $norm = { param($t) $t = $t.ToLower() -replace 'ä', 'ae' -replace 'ö', 'oe' -replace 'ü', 'ue' -replace 'ß', 'ss'
        $t = $t.Normalize([Text.NormalizationForm]::FormD) -replace '\p{Mn}', ''
        $t -replace '[^a-z0-9\-]', '' }
    $g = & $norm $Given; $s = & $norm $Sur
    $r = $Pattern -replace '\{g\}', $g -replace '\{g1\}', $(if ($g) { $g.Substring(0, 1) } else { '' }) -replace '\{s\}', $s
    if ($r.Length -gt 20) { $r = $r.Substring(0, 20) }
    $r.Trim('.')
}

# --------------------------------- Lesen -------------------------------------
function Get-DUUser {
    <# .SYNOPSIS  Benutzer mit OU, Status, Basisordner, Gruppen (ohne RSAT). #>
    [CmdletBinding()] param([string]$Filter)
    $ctx = Get-DUAdContext
    $f = if ($Filter) { "(&(objectCategory=person)(objectClass=user)(|(sAMAccountName=*$Filter*)(displayName=*$Filter*)))" } else { '(&(objectCategory=person)(objectClass=user))' }
    foreach ($u in @(Search-DUAd -Base $ctx.Dn -Filter $f -Props 'sAMAccountName', 'displayName', 'givenName', 'sn', 'userPrincipalName', 'distinguishedName', 'userAccountControl', 'department', 'title', 'homeDrive', 'homeDirectory', 'profilePath', 'scriptPath', 'memberOf', 'lastLogonTimestamp', 'pwdLastSet', 'mail', 'description' | Sort-Object sAMAccountName)) {
        $uac = [int]$u.userAccountControl
        [pscustomobject]@{ Login = [string]$u.sAMAccountName; Name = [string]$u.displayName; GivenName = [string]$u.givenName; Surname = [string]$u.sn; UPN = [string]$u.userPrincipalName
            Enabled = -not ($uac -band 2); OU = Format-DUDn (Get-DUOuFromDn $u.distinguishedName); Department = [string]$u.department; Title = [string]$u.title; Mail = [string]$u.mail
            HomeDrive = [string]$u.homeDrive; HomeDirectory = [string]$u.homeDirectory; ProfilePath = [string]$u.profilePath; ScriptPath = [string]$u.scriptPath
            Groups = (@($u.memberOf | Where-Object { $_ } | ForEach-Object { (($_ -split '(?<!\\),')[0]) -replace '^CN=' } | Sort-Object) -join ', ')
            GroupCount = @($u.memberOf | Where-Object { $_ }).Count; LastLogon = ConvertFrom-DUFileTime $u.lastLogonTimestamp; PasswordSet = ConvertFrom-DUFileTime $u.pwdLastSet
            Description = [string]$u.description; Dn = [string]$u.distinguishedName }
    }
}
function Get-DUGroup {
    <# .SYNOPSIS  Gruppen mit Bereich, Typ, Mitgliederzahl, Mitgliedern und OU (ohne RSAT). #>
    [CmdletBinding()] param([string]$Filter)
    $ctx = Get-DUAdContext
    $f = if ($Filter) { "(&(objectClass=group)(|(sAMAccountName=*$Filter*)(description=*$Filter*)))" } else { '(objectClass=group)' }
    foreach ($g in @(Search-DUAd -Base $ctx.Dn -Filter $f -Props 'sAMAccountName', 'groupType', 'member', 'memberOf', 'description', 'distinguishedName', 'mail', 'managedBy' | Sort-Object sAMAccountName)) {
        $t = [int]$g.groupType
        [pscustomobject]@{ Name = [string]$g.sAMAccountName
            Scope = $(if ($t -band 2) { 'Global' } elseif ($t -band 4) { 'Lokal (Domäne)' } elseif ($t -band 8) { 'Universal' } elseif ($t -band 1) { 'Vordefiniert' } else { '' })
            Type = $(if ($t -band 0x80000000) { 'Sicherheit' } else { 'Verteiler' })
            Members = @($g.member | Where-Object { $_ }).Count
            MemberNames = (@($g.member | Where-Object { $_ } | ForEach-Object { (($_ -split '(?<!\\),')[0]) -replace '^CN=' } | Sort-Object) -join ', ')
            MemberOf = (@($g.memberOf | Where-Object { $_ } | ForEach-Object { (($_ -split '(?<!\\),')[0]) -replace '^CN=' }) -join ', ')
            Description = [string]$g.description; OU = Format-DUDn (Get-DUOuFromDn $g.distinguishedName); Dn = [string]$g.distinguishedName
            BuiltIn = ([string]$g.distinguishedName -match ',CN=Builtin,') }
    }
}
function Get-DUOrganizationalUnit {
    <# .SYNOPSIS  OUs (und die Standard-Container Users/Computers) als DN-Liste für Auswahlfelder. #>
    [CmdletBinding()] param()
    $ctx = Get-DUAdContext
    @("CN=Users,$($ctx.Dn)", "CN=Computers,$($ctx.Dn)") + @(Search-DUAd -Base $ctx.Dn -Filter '(objectClass=organizationalUnit)' -Props 'distinguishedName' | ForEach-Object { [string]$_.distinguishedName } | Sort-Object { (@($_ -split '(?<!\\),')[($_ -split '(?<!\\),').Count..0]) -join ',' })
}

# ---------------------------- Benutzer anlegen --------------------------------
function Get-DUNewUserPlan {
    # Plan aus Vorlage + Eingaben (testbar: Vorlage als Objekt)
    param($Template, [string]$GivenName, [string]$Surname, [string]$SamAccountName, [string]$Path, [string]$UpnSuffix, [bool]$CopyGroups = $true, [string]$HomeRoot, [string]$HomeDrive)
    $old = if ($Template) { [string]$Template.SamAccountName } else { '' }
    $repl = { param($v) if ($v -and $old) { ([string]$v) -ireplace [regex]::Escape($old), $SamAccountName } else { $v } }
    $hd = if ($HomeRoot) { $HomeRoot.TrimEnd('\') + '\' + $SamAccountName } elseif ($Template -and $Template.HomeDirectory) { & $repl $Template.HomeDirectory } else { '' }
    [pscustomobject]@{
        Name = "$GivenName $Surname".Trim(); GivenName = $GivenName; Surname = $Surname; SamAccountName = $SamAccountName
        UPN = "$SamAccountName@$UpnSuffix"; Path = $(if ($Path) { $Path } elseif ($Template) { Get-DUOuFromDn $Template.DistinguishedName } else { '' })
        Department = $(if ($Template) { $Template.Department }); Company = $(if ($Template) { $Template.Company }); Office = $(if ($Template) { $Template.Office })
        Title = $(if ($Template) { $Template.Title }); StreetAddress = $(if ($Template) { $Template.StreetAddress }); City = $(if ($Template) { $Template.City }); PostalCode = $(if ($Template) { $Template.PostalCode })
        Country = $(if ($Template) { $Template.Country }); ScriptPath = $(if ($Template) { $Template.ScriptPath }); ProfilePath = $(if ($Template) { & $repl $Template.ProfilePath })
        HomeDrive = $(if ($HomeDrive) { $HomeDrive } elseif ($Template -and $Template.HomeDrive) { $Template.HomeDrive } elseif ($hd) { 'H:' } else { '' }); HomeDirectory = $hd
        Groups = @(if ($CopyGroups -and $Template) { @($Template.MemberOf | Where-Object { $_ }) })
    }
}
function New-DUUser {
    <#
    .SYNOPSIS  Benutzer anlegen - optional als Kopie einer Vorlage (OU, Gruppen, Abteilung, Firma, Adresse, Anmeldeskript, Profil- und
               Basisordner mit neuem Namen) und mit persönlichem Laufwerk (Ordner mit Rechten wird angelegt).
               Ohne -Password wird ein sicheres Startkennwort erzeugt und im Ergebnis zurückgegeben (nicht im Protokoll).
    .EXAMPLE   New-DUUser -GivenName Anna -Surname Muster -Template m.mueller -WhatIf
    .EXAMPLE   New-DUUser -GivenName Anna -Surname Muster -Template m.mueller -HomeRoot '\\SERVER01\Home$'
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$GivenName, [Parameter(Mandatory)][string]$Surname, [string]$SamAccountName, [string]$Template, [string]$Path,
          [securestring]$Password, [bool]$ChangePasswordAtLogon = $true, [bool]$Enabled = $true, [bool]$CopyGroups = $true,
          [string]$HomeRoot, [string]$HomeDrive, [switch]$NoHomeFolder, [string]$Description, [string]$Mail, [string]$ConfigPath, [hashtable]$Config)
    Assert-DUModule ActiveDirectory
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $dom = Get-ADDomain
    if (-not $SamAccountName) { $SamAccountName = ConvertTo-DUSamName $GivenName $Surname $(if ($cfg.Users -and $cfg.Users.LoginPattern) { $cfg.Users.LoginPattern } else { '{g}.{s}' }) }
    if (Get-ADUser -Filter "SamAccountName -eq '$SamAccountName'" -ErrorAction SilentlyContinue) { throw "Anmeldename '$SamAccountName' ist bereits vergeben." }
    $tpl = $null
    if ($Template) { $tpl = Get-ADUser -Identity $Template -Properties MemberOf, Department, Company, Office, Title, StreetAddress, City, PostalCode, Country, ScriptPath, ProfilePath, HomeDrive, HomeDirectory, UserPrincipalName }
    $suffix = if ($tpl -and $tpl.UserPrincipalName -match '@(.+)$') { $Matches[1] } else { $dom.DNSRoot }
    if (-not $HomeRoot -and $cfg.Users -and $cfg.Users.HomeRoot -and -not ($tpl -and $tpl.HomeDirectory)) { $HomeRoot = $cfg.Users.HomeRoot }
    $plan = Get-DUNewUserPlan -Template $tpl -GivenName $GivenName -Surname $Surname -SamAccountName $SamAccountName -Path $Path -UpnSuffix $suffix -CopyGroups $CopyGroups -HomeRoot $HomeRoot -HomeDrive $HomeDrive
    if (-not $plan.Path) { $plan.Path = $dom.UsersContainer }
    if ($NoHomeFolder) { $plan.HomeDirectory = ''; $plan.HomeDrive = '' }
    $txt = "Benutzer $($plan.Name) ($SamAccountName, $($plan.UPN)) in $(Format-DUDn $plan.Path)$(if ($tpl) { " als Kopie von $Template" }); Gruppen: $(@($plan.Groups | ForEach-Object { (($_ -split '(?<!\\),')[0]) -replace '^CN=' }) -join ', ')$(if ($plan.HomeDirectory) { "; Laufwerk $($plan.HomeDrive) -> $($plan.HomeDirectory)" })"
    Write-DULog "Vorschau: $txt"
    if (-not $PSCmdlet.ShouldProcess($SamAccountName, "Benutzer anlegen: $txt")) { return $plan }
    $plain = $null
    if (-not $Password) { $plain = New-DUPassword 16; $Password = ConvertTo-SecureString $plain -AsPlainText -Force }
    $p = @{ Name = $plan.Name; GivenName = $GivenName; Surname = $Surname; DisplayName = $plan.Name; SamAccountName = $SamAccountName; UserPrincipalName = $plan.UPN
            Path = $plan.Path; AccountPassword = $Password; Enabled = $Enabled; ChangePasswordAtLogon = $ChangePasswordAtLogon; ErrorAction = 'Stop' }
    foreach ($k in 'Department', 'Company', 'Office', 'Title', 'StreetAddress', 'City', 'PostalCode', 'Country', 'ScriptPath', 'ProfilePath') { if ($plan.$k) { $p[$k] = $plan.$k } }
    if ($Description) { $p.Description = $Description }; if ($Mail) { $p.EmailAddress = $Mail }
    New-ADUser @p
    $grpErr = @()
    foreach ($g in @($plan.Groups)) { try { Add-ADGroupMember -Identity $g -Members $SamAccountName -ErrorAction Stop } catch { $grpErr += "$g ($($_.Exception.Message))" } }
    $homeRes = ''
    if ($plan.HomeDirectory) { try { New-DUHomeFolder -SamAccountName $SamAccountName -Path $plan.HomeDirectory -Drive $plan.HomeDrive -Confirm:$false; $homeRes = 'angelegt' } catch { $homeRes = "FEHLER: $($_.Exception.Message)" } }
    Write-DULog "Benutzer $SamAccountName angelegt$(if ($grpErr) { ", Gruppenfehler: $($grpErr -join '; ')" })$(if ($homeRes) { ", Basisordner $homeRes" })." 'OK'
    [pscustomobject]@{ SamAccountName = $SamAccountName; UPN = $plan.UPN; Path = $plan.Path; Groups = @($plan.Groups).Count; HomeDirectory = $plan.HomeDirectory; Home = $homeRes
                       InitialPassword = $plain; ChangeAtLogon = $ChangePasswordAtLogon; GroupErrors = ($grpErr -join '; ') }
}
function New-DUHomeFolder {
    <#
    .SYNOPSIS  Persönlichen Ordner (Basisordner) anlegen: Ordner im Stammpfad, Rechte Benutzer "Ändern", Vererbung von oben
               (Admins/SYSTEM), Eintrag Basisordner + Laufwerk im Benutzerkonto.
    .EXAMPLE   New-DUHomeFolder -SamAccountName anna.muster -Path '\\SERVER01\Home$\anna.muster' -Drive H:
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$SamAccountName, [Parameter(Mandatory)][string]$Path, [string]$Drive = 'H:', [switch]$NoAdUpdate)
    if (-not $PSCmdlet.ShouldProcess($SamAccountName, "Basisordner $Path ($Drive) anlegen")) { return }
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force | Out-Null }
    $acl = Get-Acl -LiteralPath $Path
    $id = New-Object Security.Principal.NTAccount("$env:USERDOMAIN\$SamAccountName")
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($id, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    Set-Acl -LiteralPath $Path -AclObject $acl
    if (-not $NoAdUpdate) { Assert-DUModule ActiveDirectory; Set-ADUser -Identity $SamAccountName -HomeDirectory $Path -HomeDrive $Drive }
    Write-DULog "Basisordner $Path für $SamAccountName angelegt ($Drive)." 'OK'
}
function Set-DUUser {
    <#
    .SYNOPSIS  Benutzer aktivieren/deaktivieren, Kennwort zurücksetzen, verschieben. Vorher Sicherung der Kontodaten (JSON).
    .EXAMPLE   Set-DUUser -SamAccountName anna.muster -ResetPassword        # erzeugt Startkennwort, Wechsel bei Anmeldung
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string[]]$SamAccountName, [switch]$Enable, [switch]$Disable, [switch]$ResetPassword, [securestring]$Password, [switch]$Unlock, [string]$MoveTo, [string]$ConfigPath, [hashtable]$Config)
    Assert-DUModule ActiveDirectory
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $what = @(); if ($Enable) { $what += 'aktivieren' }; if ($Disable) { $what += 'deaktivieren' }; if ($ResetPassword -or $Password) { $what += 'Kennwort zurücksetzen' }; if ($Unlock) { $what += 'entsperren' }; if ($MoveTo) { $what += "verschieben nach $(Format-DUDn $MoveTo)" }
    if (-not $what) { throw 'Keine Aktion angegeben.' }
    foreach ($s in $SamAccountName) {
        if (-not $PSCmdlet.ShouldProcess($s, ($what -join ', '))) { continue }
        $u = Get-ADUser -Identity $s -Properties *
        $null = Save-DUAdSnapshot -Name "User_$s" -Object ($u | Select-Object SamAccountName, DistinguishedName, Enabled, MemberOf, HomeDirectory, HomeDrive, ProfilePath, ScriptPath, Department, Title) -Config $cfg
        $plain = $null
        if ($Enable) { Enable-ADAccount -Identity $s }; if ($Disable) { Disable-ADAccount -Identity $s }; if ($Unlock) { Unlock-ADAccount -Identity $s }
        if ($ResetPassword -or $Password) { if (-not $Password) { $plain = New-DUPassword 16; $Password = ConvertTo-SecureString $plain -AsPlainText -Force }; Set-ADAccountPassword -Identity $s -Reset -NewPassword $Password; Set-ADUser -Identity $s -ChangePasswordAtLogon $true }
        if ($MoveTo) { Move-ADObject -Identity $u.DistinguishedName -TargetPath $MoveTo }
        Write-DULog "Benutzer $s : $($what -join ', ')" 'OK'
        [pscustomobject]@{ SamAccountName = $s; Action = ($what -join ', '); InitialPassword = $plain }
    }
}

# --------------------------------- Löschen (v4.6.1) ---------------------------
function Test-DUAdRecycleBin {
    <# .SYNOPSIS  Ist der AD-Papierkorb aktiviert? (gelöschte Benutzer lassen sich dann mit allen Attributen und Gruppen wiederherstellen) #>
    [CmdletBinding()] param()
    $ctx = Get-DUAdContext
    $f = @(Search-DUAd -Base "CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,$($ctx.Config)" -Filter '(cn=Recycle Bin Feature)' -Props 'msDS-EnabledFeatureBL' -Scope OneLevel)[0]
    [bool]($f -and @($f.'msDS-EnabledFeatureBL' | Where-Object { $_ }).Count)
}
function Enable-DUAdRecycleBin {
    <#
    .SYNOPSIS  AD-Papierkorb aktivieren (Microsoft-Empfehlung). NICHT rückgängig zu machen; braucht Organisations-Admins und Gesamtstruktur-Funktionsebene 2008 R2+.
    .EXAMPLE   Enable-DUAdRecycleBin -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')] param()
    Assert-DUModule ActiveDirectory
    if (Test-DUAdRecycleBin) { Write-DULog 'AD-Papierkorb ist bereits aktiviert.' 'OK'; return $true }
    $forest = (Get-ADForest).Name
    if (-not $PSCmdlet.ShouldProcess($forest, 'AD-Papierkorb aktivieren (nicht rückgängig zu machen)')) { return $false }
    Enable-ADOptionalFeature -Identity 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target $forest -Confirm:$false
    Write-DULog "AD-Papierkorb in $forest aktiviert." 'OK'
    $true
}
$script:DUSystemUserRx = '(?i)^(krbtgt|SM_[0-9a-f]+|HealthMailbox|MSOL_|AAD_|SBSMonAcct|spfarm|spsearch|spwebapp|IUSR_|IWAM_|ASPNET|TsInternetUser|SUPPORT_|DefaultAccount|WDAGUtilityAccount|Exchange|SharePoint|svc[_\-.]|sql)'
function Get-DUUserRemovalCheck {
    <# .SYNOPSIS  Prüft vor dem Löschen: Systemkonto, Dienstkonto (SPN), Administrator, kürzlich angemeldet, Basisordner. Ergebnis je Benutzer mit Block (nie löschen) und Warnungen. #>
    [CmdletBinding()] param([Parameter(Mandatory)][string[]]$SamAccountName, [datetime]$Now = (Get-Date))
    $ctx = Get-DUAdContext
    foreach ($s in $SamAccountName) {
        $u = @(Search-DUAd -Base $ctx.Dn -Filter "(&(objectCategory=person)(objectClass=user)(sAMAccountName=$s))" -Props 'sAMAccountName', 'displayName', 'distinguishedName', 'objectSid', 'servicePrincipalName', 'adminCount', 'isCriticalSystemObject', 'memberOf', 'lastLogonTimestamp', 'homeDirectory', 'description', 'userAccountControl')[0]
        if (-not $u) { [pscustomobject]@{ Login = $s; Found = $false; Block = 'nicht gefunden'; Warnings = @(); HomeDirectory = ''; Dn = ''; Name = '' }; continue }
        $sid = ''; try { $sid = (New-Object System.Security.Principal.SecurityIdentifier([byte[]]$u.objectSid, 0)).Value } catch { try { $sid = [string]$u.objectSid } catch { } }
        $block = ''
        if ($s -eq 'krbtgt' -or $sid -match '-(500|501|502|503)$') { $block = 'eingebautes Konto (Administrator/Gast/krbtgt) - wird nie gelöscht' }
        elseif ([string]$u.isCriticalSystemObject -eq 'True') { $block = 'kritisches Systemobjekt - wird nie gelöscht' }
        $w = @()
        if ($s -match $script:DUSystemUserRx -or "$($u.displayName) $($u.description)" -match '(?i)exchange|sharepoint|dienst|service|systemkonto|discovery|federation') { $w += 'sieht nach System-/Dienstkonto aus (Exchange, SharePoint, SBS, Dienst) - Anwendung kann danach ausfallen' }
        if (@($u.servicePrincipalName | Where-Object { $_ }).Count) { $w += "hat Dienstprinzipalnamen (SPN), wird wohl von einem Dienst benutzt: $((@($u.servicePrincipalName) | Select-Object -First 2) -join ', ')" }
        if ([string]$u.adminCount -eq '1') { $w += 'ist/war Mitglied einer Admin-Gruppe (adminCount=1)' }
        $priv = @($u.memberOf | Where-Object { $_ -match '(?i)^CN=(Domänen-Admins|Domain Admins|Organisations-Admins|Enterprise Admins|Schema-Admins|Schema Admins|Administratoren|Administrators),' })
        if ($priv) { $w += "Mitglied von $((@($priv | ForEach-Object { (($_ -split '(?<!\\),')[0]) -replace '^CN=' })) -join ', ')" }
        $ll = ConvertFrom-DUFileTime $u.lastLogonTimestamp
        if ($ll -and ($Now - [datetime]$ll).TotalDays -lt 30) { $w += "hat sich vor $([int]($Now - [datetime]$ll).TotalDays) Tagen noch angemeldet ($(([datetime]$ll).ToString('dd.MM.yyyy')))" }
        if (-not ([int]$u.userAccountControl -band 2)) { $w += 'Konto ist noch aktiv (Tipp: erst deaktivieren, nach einigen Wochen löschen)' }
        [pscustomobject]@{ Login = [string]$u.sAMAccountName; Found = $true; Block = $block; Warnings = $w; HomeDirectory = [string]$u.homeDirectory; Dn = [string]$u.distinguishedName; Name = [string]$u.displayName }
    }
}
function Remove-DUUser {
    <#
    .SYNOPSIS  Benutzer löschen. Vorher: Prüfung (Systemkonten werden nie gelöscht, Warnungen nur mit -Force), Sicherung aller Attribute und Gruppen (Cache\AdBackup\<Zeit>\UserDelete_<Name>.json).
               Basisordner: Keep (Standard, bleibt), Archive (umbenennen in <Name>_geloescht_<Datum>), Delete (löschen - nur wenn der Ordnername der Anmeldename ist).
               Mit aktiviertem AD-Papierkorb ist der Benutzer samt Gruppen wiederherstellbar (Restore-DUDeletedUser).
    .EXAMPLE   Remove-DUUser -SamAccountName max.alt -HomeFolder Archive -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string[]]$SamAccountName, [ValidateSet('Keep', 'Archive', 'Delete')][string]$HomeFolder = 'Keep', [switch]$Force, [string]$ConfigPath, [hashtable]$Config)
    Assert-DUModule ActiveDirectory
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $rb = $false; try { $rb = Test-DUAdRecycleBin } catch { }
    foreach ($c in @(Get-DUUserRemovalCheck -SamAccountName $SamAccountName)) {
        $res = [ordered]@{ Login = $c.Login; Deleted = $false; Backup = $null; Home = ''; Restorable = $rb; Message = '' }
        if (-not $c.Found -or $c.Block) { $res.Message = "übersprungen: $($c.Block)"; Write-DULog "Benutzer $($c.Login) löschen | $($res.Message)" 'WARN'; [pscustomobject]$res; continue }
        if (@($c.Warnings).Count -and -not $Force) { $res.Message = "übersprungen (mit -Force trotzdem löschen): $(@($c.Warnings) -join '; ')"; Write-DULog "Benutzer $($c.Login) löschen | $($res.Message)" 'WARN'; [pscustomobject]$res; continue }
        $hd = ''; if ($HomeFolder -ne 'Keep' -and $c.HomeDirectory) { $hd = " - Basisordner $($c.HomeDirectory): $(if ($HomeFolder -eq 'Archive') { 'umbenennen (archivieren)' } else { 'LÖSCHEN' })" }
        if (-not $PSCmdlet.ShouldProcess("$($c.Login) ($($c.Name))", "Benutzer löschen$hd$(if (-not $rb) { ' - AD-Papierkorb AUS: nur über die Sicherung neu anlegbar (neue SID)' })")) { continue }
        $u = Get-ADUser -Identity $c.Login -Properties *
        $snap = [ordered]@{}
        foreach ($p in @($u.PSObject.Properties | Where-Object { $_.Name -notmatch '^(PropertyNames|AddedProperties|RemovedProperties|ModifiedProperties|PropertyCount|nTSecurityDescriptor|thumbnailPhoto|userCertificate|msExch.*Blob)$' })) {
            $v = $p.Value; if ($null -eq $v) { continue }
            if ($v -is [byte[]]) { $snap[$p.Name] = [Convert]::ToBase64String($v) } elseif ($v -is [System.Collections.ICollection] -and -not ($v -is [string])) { $snap[$p.Name] = @($v | ForEach-Object { [string]$_ }) } else { $snap[$p.Name] = [string]$v }
        }
        $res.Backup = Save-DUAdSnapshot -Name "UserDelete_$($c.Login)" -Object ([pscustomobject]$snap) -Config $cfg
        if ($HomeFolder -ne 'Keep' -and $c.HomeDirectory -and (Test-Path -LiteralPath $c.HomeDirectory)) {
            $leaf = Split-Path $c.HomeDirectory -Leaf
            try {
                if ($HomeFolder -eq 'Archive') { $new = "$($leaf)_geloescht_$(Get-Date -Format 'yyyyMMdd')"; Rename-Item -LiteralPath $c.HomeDirectory -NewName $new -ErrorAction Stop; $res.Home = "umbenannt in $new" }
                elseif ($leaf -ieq $c.Login) { Remove-Item -LiteralPath $c.HomeDirectory -Recurse -Force -ErrorAction Stop; $res.Home = 'gelöscht' }
                else { $res.Home = "nicht gelöscht: Ordnername '$leaf' ist nicht der Anmeldename" }
            } catch { $res.Home = "Fehler: $($_.Exception.Message)" }
        }
        Remove-ADObject -Identity $u.DistinguishedName -Recursive -Confirm:$false
        $res.Deleted = $true; $res.Message = "gelöscht$(if ($rb) { ' (im AD-Papierkorb, wiederherstellbar)' })"
        Write-DULog "Benutzer $($c.Login) gelöscht | Sicherung $($res.Backup)$(if ($res.Home) { " | Basisordner: $($res.Home)" })" 'OK'
        [pscustomobject]$res
    }
}
function Get-DUDeletedUser {
    <# .SYNOPSIS  Gelöschte Benutzer im AD-Papierkorb (wiederherstellbar mit Restore-DUDeletedUser). #>
    [CmdletBinding()] param()
    Assert-DUModule ActiveDirectory
    Get-ADObject -Filter 'objectClass -eq "user" -and isDeleted -eq $true -and objectCategory -eq "person"' -IncludeDeletedObjects -Properties sAMAccountName, whenChanged, lastKnownParent, displayName |
        ForEach-Object { [pscustomobject]@{ Login = [string]$_.sAMAccountName; Name = [string]$_.displayName; Geloescht = $_.whenChanged; OU = [string]$_.lastKnownParent; Guid = [string]$_.ObjectGUID } }
}
function Restore-DUDeletedUser {
    <#
    .SYNOPSIS  Gelöschten Benutzer aus dem AD-Papierkorb wiederherstellen (mit SID, Gruppen und Attributen; Konto bleibt wie vorher aktiv/deaktiviert).
    .EXAMPLE   Restore-DUDeletedUser -SamAccountName max.alt
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')] param([Parameter(Mandatory)][string]$SamAccountName)
    Assert-DUModule ActiveDirectory
    $o = @(Get-ADObject -Filter "sAMAccountName -eq '$SamAccountName' -and isDeleted -eq `$true" -IncludeDeletedObjects -Properties whenChanged | Sort-Object whenChanged -Descending)[0]
    if (-not $o) { throw "'$SamAccountName' ist nicht im AD-Papierkorb." }
    if (-not $PSCmdlet.ShouldProcess($SamAccountName, 'aus dem AD-Papierkorb wiederherstellen')) { return }
    Restore-ADObject -Identity $o.ObjectGUID
    Write-DULog "Benutzer $SamAccountName aus dem AD-Papierkorb wiederhergestellt." 'OK'
}

# --------------------------------- Gruppen ------------------------------------
function New-DUGroup {
    <#
    .SYNOPSIS  Gruppe anlegen, optional als Kopie (Mitglieder und Mitgliedschaften der Vorlage).
    .EXAMPLE   New-DUGroup -Name 'GG-Buchhaltung' -Path 'OU=Gruppen,DC=contoso,DC=local' -Description 'Abteilung Buchhaltung'
    .EXAMPLE   New-DUGroup -Name 'GG-Einkauf' -CopyFrom 'GG-Buchhaltung' -CopyMembers:$false
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$Name, [string]$Path, [ValidateSet('Global', 'DomainLocal', 'Universal')][string]$Scope = 'Global', [ValidateSet('Security', 'Distribution')][string]$Category = 'Security',
          [string]$Description, [string]$CopyFrom, [bool]$CopyMembers = $true, [bool]$CopyMemberOf = $true, [string[]]$Members)
    Assert-DUModule ActiveDirectory
    if (Get-ADGroup -Filter "SamAccountName -eq '$Name'" -ErrorAction SilentlyContinue) { throw "Gruppe '$Name' gibt es bereits." }
    $src = if ($CopyFrom) { Get-ADGroup -Identity $CopyFrom -Properties Members, MemberOf, Description, GroupScope, GroupCategory } else { $null }
    if ($src) { if (-not $PSBoundParameters.ContainsKey('Scope')) { $Scope = [string]$src.GroupScope }; if (-not $PSBoundParameters.ContainsKey('Category')) { $Category = [string]$src.GroupCategory }; if (-not $Path) { $Path = Get-DUOuFromDn $src.DistinguishedName }; if (-not $Description) { $Description = $src.Description } }
    if (-not $Path) { $Path = (Get-ADDomain).UsersContainer }
    $mem = @($Members) + @(if ($src -and $CopyMembers) { @($src.Members) }) | Where-Object { $_ }
    $mof = @(if ($src -and $CopyMemberOf) { @($src.MemberOf) }) | Where-Object { $_ }
    $txt = "Gruppe $Name ($Scope/$Category) in $(Format-DUDn $Path)$(if ($src) { " als Kopie von $CopyFrom" }); Mitglieder: $(@($mem).Count); Mitglied in: $(@($mof | ForEach-Object { (($_ -split '(?<!\\),')[0]) -replace '^CN=' }) -join ', ')"
    if (-not $PSCmdlet.ShouldProcess($Name, "anlegen: $txt")) { return }
    New-ADGroup -Name $Name -SamAccountName $Name -GroupScope $Scope -GroupCategory $Category -Path $Path -Description $Description -ErrorAction Stop
    if ($mem) { Add-ADGroupMember -Identity $Name -Members $mem }
    foreach ($g in $mof) { try { Add-ADGroupMember -Identity $g -Members $Name -ErrorAction Stop } catch { Write-DULog "Mitgliedschaft $g : $($_.Exception.Message)" 'WARN' } }
    Write-DULog "Gruppe angelegt: $txt" 'OK'
}
function Set-DUGroupMember {
    <#
    .SYNOPSIS  Mitglieder einer Gruppe hinzufügen/entfernen. Vorher Sicherung der Mitgliederliste (JSON).
    .EXAMPLE   Set-DUGroupMember -Group 'GG-Buchhaltung' -Add anna.muster -Remove max.alt
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$Group, [string[]]$Add, [string[]]$Remove, [string]$ConfigPath, [hashtable]$Config)
    Assert-DUModule ActiveDirectory
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $txt = "$(if ($Add) { "+ $($Add -join ', ') " })$(if ($Remove) { "- $($Remove -join ', ')" })".Trim()
    if (-not $txt) { throw 'Nichts zu tun (-Add/-Remove).' }
    if ($Group -match '^(Domänen-Admins|Domain Admins|Organisations-Admins|Enterprise Admins|Schema-Admins|Schema Admins|Administratoren|Administrators)$' -and $Add) { Write-DULog "Achtung: Mitglieder für privilegierte Gruppe $Group" 'WARN' }
    if (-not $PSCmdlet.ShouldProcess($Group, "Mitglieder ändern: $txt")) { return }
    $null = Save-DUAdSnapshot -Name "Group_$Group" -Object @{ Group = $Group; Members = @(Get-ADGroupMember -Identity $Group | ForEach-Object SamAccountName) } -Config $cfg
    if ($Add) { Add-ADGroupMember -Identity $Group -Members $Add }
    if ($Remove) { Remove-ADGroupMember -Identity $Group -Members $Remove -Confirm:$false }
    Write-DULog "Gruppe $Group : $txt" 'OK'
}
function Copy-DUGroupMembership {
    <#
    .SYNOPSIS  Gruppenmitgliedschaften eines Benutzers auf einen anderen übertragen (z. B. Nachfolger). Nur fehlende werden ergänzt.
    .EXAMPLE   Copy-DUGroupMembership -From max.alt -To anna.muster -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$From, [Parameter(Mandatory)][string]$To, [string]$ConfigPath, [hashtable]$Config)
    Assert-DUModule ActiveDirectory
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $src = @((Get-ADUser $From -Properties MemberOf).MemberOf); $dst = @((Get-ADUser $To -Properties MemberOf).MemberOf)
    $add = @($src | Where-Object { $dst -notcontains $_ })
    $names = @($add | ForEach-Object { (($_ -split '(?<!\\),')[0]) -replace '^CN=' })
    if (-not $add) { Write-DULog "$To hat bereits alle Gruppen von $From."; return }
    if (-not $PSCmdlet.ShouldProcess($To, "Gruppen von $From übernehmen: $($names -join ', ')")) { return }
    $null = Save-DUAdSnapshot -Name "User_${To}_Gruppen" -Object @{ User = $To; MemberOf = $dst } -Config $cfg
    foreach ($g in $add) { try { Add-ADGroupMember -Identity $g -Members $To -ErrorAction Stop } catch { Write-DULog "$g : $($_.Exception.Message)" 'WARN' } }
    Write-DULog "$To : Gruppen von $From übernommen ($($names -join ', '))" 'OK'
}

# ----------------------- Freigaben für Home und Umleitung -----------------------
$script:UserShareBlock = {
    param([string]$LocalPath, [string]$ShareName, [string]$GroupSid)
    $o = [ordered]@{ Server = $env:COMPUTERNAME; Path = $LocalPath; Share = $ShareName; Steps = @() }
    if (-not (Test-Path $LocalPath)) { New-Item -ItemType Directory -Path $LocalPath -Force | Out-Null; $o.Steps += 'Ordner angelegt' }
    # NTFS nach Microsoft-Empfehlung für Basisordner/Ordnerumleitung
    $sid = { param($s) New-Object Security.Principal.SecurityIdentifier($s) }
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((& $sid 'S-1-5-32-544'), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((& $sid 'S-1-5-18'), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((& $sid 'S-1-3-0'), 'FullControl', 'ContainerInherit,ObjectInherit', 'InheritOnly', 'Allow')))
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((& $sid $GroupSid), 'ListDirectory, AppendData, Traverse, ReadAttributes, ReadPermissions', 'None', 'None', 'Allow')))
    $old = (Get-Acl $LocalPath).Sddl
    Set-Acl -Path $LocalPath -AclObject $acl; $o.Steps += 'NTFS-Rechte gesetzt (Admins/SYSTEM Vollzugriff, ERSTELLER-BESITZER Vollzugriff Unterordner, Gruppe nur Ordner anlegen)'
    $o.OldSddl = $old
    if (-not (Get-SmbShare -Name $ShareName -ErrorAction SilentlyContinue)) {
        $au = (& $sid 'S-1-5-11').Translate([Security.Principal.NTAccount]).Value
        $adm = (& $sid 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value
        New-SmbShare -Name $ShareName -Path $LocalPath -FullAccess $au, $adm -FolderEnumerationMode AccessBased -CachingMode None | Out-Null
        $o.Steps += "Freigabe $ShareName angelegt (zugriffsbasierte Aufzählung, Offline-Dateien aus)"
    } else { $o.Steps += "Freigabe $ShareName gibt es bereits (unverändert)" }
    [pscustomobject]$o
}
function Get-DUDomainUsersSid {
    # SID der Gruppe Domänen-Benutzer (sprachunabhängig: Domänen-SID + 513)
    $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$((Get-DUAdContext).Dn)")
    $sid = New-Object Security.Principal.SecurityIdentifier([byte[]]$de.Properties['objectSid'][0], 0)
    "$($sid.Value)-513"
}
function New-DUUserShare {
    <#
    .SYNOPSIS  Freigabe für persönliche Laufwerke (Home$) oder Ordnerumleitung (Umleitung$) auf einem Server einrichten:
               Ordner, NTFS-Rechte nach Microsoft-Empfehlung (jeder Benutzer sieht nur seinen Ordner), Freigabe mit
               zugriffsbasierter Aufzählung. Alte Rechte werden gesichert (SDDL im Ergebnis/Protokoll).
    .EXAMPLE   New-DUUserShare -ComputerName SERVER01 -LocalPath 'D:\Home' -ShareName 'Home$'
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$ComputerName, [Parameter(Mandatory)][string]$LocalPath, [string]$ShareName = 'Home$', [string]$Group, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $gsid = if ($Group) { (Resolve-DUGroup $Group).Sid } else { Get-DUDomainUsersSid }
    if (-not $PSCmdlet.ShouldProcess($ComputerName, "Freigabe \\$ComputerName\$ShareName -> $LocalPath einrichten (NTFS-Rechte werden ersetzt)")) { return }
    $r = @(Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:UserShareBlock -ArgumentList $LocalPath, $ShareName, $gsid -Credential $Credential)[0]
    if (-not $r.Ok) { throw "Freigabe: $($r.Error)" }
    $f = Save-DUAdSnapshot -Name "Share_${ComputerName}_$($ShareName -replace '\$', '')" -Object $r.Data -Config $cfg
    Write-DULog "Freigabe \\$ComputerName\$ShareName : $(@($r.Data.Steps) -join '; ') (alte Rechte: $f)" 'OK'
    $r.Data
}

# ------------------------------- Ordnerumleitung -------------------------------
$script:DUKnownFolders = @{ '{FDD39AD0-238F-46AF-ADB4-6C85480369C7}' = 'Dokumente'; '{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}' = 'Desktop'; '{33E28130-4E1E-4676-835A-98395C3BC3BB}' = 'Bilder'
    '{4BD8D571-6D19-48D3-BE97-422220080E43}' = 'Musik'; '{18989B1D-99B5-455B-841C-AB7C74E4DDFC}' = 'Videos'; '{1777F761-68AD-4D8A-87BD-30B759FA33DD}' = 'Favoriten'; '{374DE290-123F-4565-9164-39C4925E467B}' = 'Downloads'
    '{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}' = 'AppData (Roaming)'; '{625B53C3-AB48-4EC1-BA1F-A1EF4146FC19}' = 'Startmenü'; '{56784854-C6CB-462B-8169-88E350ACB882}' = 'Kontakte'
    '{BFB9D5E0-C6A9-404C-B2B2-AE6DB6AF4968}' = 'Links'; '{7D1D3A04-DEBB-4115-95CF-2F29DA2920DA}' = 'Suchvorgänge'; '{4C5C32FF-BB9D-43B0-B5B4-2D72E54EAAA4}' = 'Gespeicherte Spiele' }
function ConvertFrom-DUFdeploy {
    # fdeploy1.ini / fdeploy.ini -> Ordner, Gruppe (SID), Ziel (testbar)
    param([string]$Text, [string]$GpoName)
    $sec = ''; $status = @{}
    foreach ($l in ($Text -split "`r?`n")) {
        if ($l -match '^\s*\[(.+)\]\s*$') { $sec = $Matches[1]; continue }
        if ($l -notmatch '^\s*([^=]+?)\s*=\s*(.*)$') { continue }
        $k = $Matches[1]; $v = $Matches[2]
        if ($sec -eq 'FolderStatus') { $status[$k] = $v; continue }
        if ($k -match '^[sS]-1-') {
            $fid = ($sec -split '_')[0]
            $name = if ($script:DUKnownFolders[$fid.ToUpper()]) { $script:DUKnownFolders[$fid.ToUpper()] } else { $sec }
            $grp = try { (New-Object Security.Principal.SecurityIdentifier($k)).Translate([Security.Principal.NTAccount]).Value } catch { $k }
            [pscustomobject]@{ Folder = $name; Group = $grp; Target = $v; Status = $status[$sec]; GpoName = $GpoName }
        }
    }
}
function Get-DUFolderRedirection {
    <# .SYNOPSIS  Ordnerumleitungen aus allen GPOs (fdeploy1.ini/fdeploy.ini): Ordner, Gruppe, Ziel. Ohne RSAT. #>
    [CmdletBinding()] param()
    foreach ($g in @(Get-DUGpo)) {
        foreach ($n in 'fdeploy1.ini', 'fdeploy.ini') {
            $f = Join-Path $g.Path "User\Documents & Settings\$n"
            if (Test-Path -LiteralPath $f) { ConvertFrom-DUFdeploy -Text ([IO.File]::ReadAllText($f)) -GpoName $g.Name; break }
        }
    }
}
function New-DUFolderRedirection {
    <#
    .SYNOPSIS  Ordnerumleitung vorbereiten: Freigabe mit richtigen Rechten (New-DUUserShare), GPO anlegen und verknüpfen
               (Computerteil aus), Anleitung mit den genauen Einstellungen schreiben und den Editor an der richtigen GPO öffnen.
               Die Ordner selbst werden im Editor ausgewählt (Benutzerkonfiguration > Richtlinien > Windows-Einstellungen >
               Ordnerumleitung) - das Dateiformat dafür ist nicht vollständig offengelegt, deshalb schreibt DomainUpdate es nicht selbst.
    .EXAMPLE   New-DUFolderRedirection -ComputerName SERVER01 -LocalPath 'D:\Umleitung' -LinkTo 'OU=Benutzer,DC=contoso,DC=local'
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$ComputerName, [Parameter(Mandatory)][string]$LocalPath, [string]$ShareName = 'Umleitung$', [string]$Group,
          [string]$GpoName = 'DomainUpdate - Ordnerumleitung', [Parameter(Mandatory)][string]$LinkTo, [string[]]$Folders = @('Dokumente', 'Desktop'), [switch]$NoEditor,
          [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $root = "\\$(($ComputerName -split '\.')[0])\$ShareName"
    if (-not $PSCmdlet.ShouldProcess($GpoName, "Ordnerumleitung vorbereiten: Freigabe $root ($LocalPath), GPO '$GpoName' verknüpft mit $LinkTo, Ordner $($Folders -join ', ')")) { return }
    $null = New-DUUserShare -ComputerName $ComputerName -LocalPath $LocalPath -ShareName $ShareName -Group $Group -Config $cfg -Credential $Credential -Confirm:$false
    if (-not @(Get-DUGpo -Name $GpoName)) { $null = New-DUGpo -Name $GpoName -LinkTo $LinkTo -Status ComputerSettingsDisabled -Comment 'Ordnerumleitung (DomainUpdate)' -Confirm:$false; Start-Sleep -Seconds 3 }
    $guide = @"
Ordnerumleitung in GPO '$GpoName' einrichten
=============================================
Benutzerkonfiguration > Richtlinien > Windows-Einstellungen > Ordnerumleitung
Für jeden Ordner ($($Folders -join ', ')): Rechtsklick > Eigenschaften
  Einstellung:      Standard - Ordner für alle Benutzer an diesen Speicherort umleiten
  Zielordner:       Einen Ordner für jeden Benutzer im Stammpfad erstellen
  Stammverzeichnis: $root
  Reiter Einstellungen:
    [x] Dem Benutzer exklusive Zugriffsrechte gewähren   (Admins sehen die Inhalte dann nur über Besitzübernahme; abwählen, wenn IT Zugriff braucht)
    [x] Inhalt von ... an den neuen Ort verschieben
    Beim Entfernen der Richtlinie: Ordner zurück an den lokalen Benutzerprofilspeicherort umleiten
Bilder, Musik, Videos: "Dem Ordner Dokumente folgen" (falls gewünscht).
Desktop/Dokumente nicht zusammen mit OneDrive-Ordnersicherung (Known Folder Move) verwenden.
Testen: an einem Client anmelden, gpupdate /force, abmelden, anmelden; Ereignisanzeige > Anwendung > Quelle "Folder Redirection".
"@
    $gf = Join-Path $cfg.Reporting.OutputPath ("Ordnerumleitung_Anleitung_{0}.txt" -f (Get-Date -Format 'yyyyMMdd_HHmm'))
    New-Item -ItemType Directory -Path (Split-Path $gf) -Force | Out-Null
    Set-Content -Path $gf -Value $guide -Encoding UTF8
    Write-DULog "Ordnerumleitung vorbereitet: Freigabe $root, GPO '$GpoName' (verknüpft mit $LinkTo). Anleitung: $gf" 'OK'
    if (-not $NoEditor) { try { Start-Process notepad.exe -ArgumentList "`"$gf`""; Edit-DUGpo -Name $GpoName -NoBackup } catch { Write-DULog "Editor: $($_.Exception.Message)" 'WARN' } }
    [pscustomobject]@{ Root = $root; Gpo = $GpoName; Guide = $gf }
}
