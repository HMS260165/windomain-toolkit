# =============================================================================
# Lokal-Update-Tool (Einzelplatz ohne Domäne, ab v5.2.0)
# Lokale Gegenstücke zu den Domänen-Funktionen: Sicherheitsvorlagen direkt in die Registrierung (statt GPO),
# lokale Kennwortrichtlinie (secedit statt Default Domain Policy), lokale Benutzer und Administratoren,
# lokale Drucker. Alle Änderungen mit Vorschau (-WhatIf), Rückfrage und Sicherung der alten Werte.
# Die Funktionen sind auch im WinDomain Toolkit nutzbar (jeweils für den Computer, auf dem sie laufen).
# Bewusst einfache Sprachmittel (Windows PowerShell 5.1), Kontonamen nie fest (SIDs).
# =============================================================================

$script:DULocalDocs = @{
    LocalAccounts = 'https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts'
    StdUser       = 'https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works'
    PwdPolicy     = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/password-policy'
    Lockout       = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/account-lockout-policy'
    Secedit       = 'https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/secedit'
    Tamper        = 'https://learn.microsoft.com/en-us/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection'
    Printers      = 'https://learn.microsoft.com/en-us/troubleshoot/windows-client/printing/printer-management-overview'
    FileHistory   = 'https://support.microsoft.com/windows/file-history-in-windows-5de0e203-ebae-05ab-db85-d5aa0a199255'
    WinBackup     = 'https://support.microsoft.com/windows/back-up-your-windows-pc-87a81f8a-78fa-456e-b521-ac0560e32338'
}

function Get-DUEdition {
    <#
    .SYNOPSIS  Welche Edition läuft: 'Domain' (WinDomain Toolkit) oder 'Lokal' (Lokal-Update-Tool, Einzelplatz ohne Domäne).
    .EXAMPLE   (Get-DUEdition).IsLokal
    #>
    [CmdletBinding()] param()
    $base = ''; try { $base = [string]$MyInvocation.MyCommand.Module.Version } catch { }
    $ver = if ($script:DUEditionVersion) { $script:DUEditionVersion } else { $base }
    [pscustomobject]@{ Edition = $script:DUEdition; Name = $script:DUProductName; IsLokal = ($script:DUEdition -eq 'Lokal'); Version = $ver; BaseVersion = $base }
}
function Test-DULokal { $script:DUEdition -eq 'Lokal' }

# ------------------------------ Sicherheitsvorlagen lokal (statt GPO) ------------------------------
function ConvertTo-DUPsRegPath([string]$Key) {
    # 'HKLM\SOFTWARE\...' -> 'HKLM:\SOFTWARE\...' (testbar)
    if ($Key -match '^(HKLM|HKCU)\\(.*)$') { return "$($Matches[1]):\$($Matches[2])" }
    $Key
}
function Split-DURegName([string]$Path) {
    # 'HKLM\A\B\Wert' -> @('HKLM\A\B', 'Wert') ohne Split-Path (testbar, auch unter Linux)
    $i = $Path.LastIndexOf('\')
    if ($i -lt 0) { return @('', $Path) }
    @($Path.Substring(0, $i), $Path.Substring($i + 1))
}
function Get-DULocalRegistryValue {
    # Ist-Werte der Vorlagen-Einstellungen aus der Registrierung dieses Computers (Richtlinien-Zweige HKLM/HKCU)
    param([object[]]$Baseline, [scriptblock]$Reader)
    if (-not $Reader) { $Reader = { param($p, $n) (Get-ItemProperty -LiteralPath $p -Name $n -ErrorAction Stop).$n } }
    foreach ($b in @($Baseline)) {
        $v = $null; $ok = $false
        try { $v = & $Reader (ConvertTo-DUPsRegPath $b.Key) $b.ValueName; $ok = ($null -ne $v) } catch { }
        if ($ok) { [pscustomobject]@{ Key = $b.Key; ValueName = $b.ValueName; Type = $b.Type; Data = $v; Deleted = $false; GpoName = 'lokal' } }
    }
}
function Test-DULocalBaseline {
    <#
    .SYNOPSIS  Sicherheitsvorlagen (Defender, Microsoft 365 Apps, Edge, Chrome) auf DIESEM Computer prüfen: Soll/Ist aus der lokalen
               Registrierung (Richtlinien-Zweige) statt aus Gruppenrichtlinien. Mit Begründung und Herstellerlink.
    .EXAMPLE   Test-DULocalBaseline -Product Edge | Format-Table Einstellung, Status, Ist, Soll
    #>
    [CmdletBinding()] param([ValidateSet('Defender', 'Office', 'Edge', 'Chrome')][string[]]$Product, [ValidateSet('Basis', 'Empfohlen', 'Streng')][string]$Level = 'Empfohlen', [scriptblock]$Reader,
                            [switch]$NoCustom, [string]$ConfigPath, [hashtable]$Config)
    # eigene Werte (Config\Sicherheitswerte.json, Bereich Lokal) sind der Maßstab statt der Empfehlung
    $ga = @{ Level = $Level; Area = 'Lokal'; NoCustom = $NoCustom }; if ($Product) { $ga.Product = $Product }; if ($Config) { $ga.Config = $Config } elseif ($ConfigPath) { $ga.ConfigPath = $ConfigPath }
    $bl = @(Get-DUGpoBaseline @ga)
    foreach ($r in @(Compare-DUGpoBaseline -Baseline $bl -Values @(Get-DULocalRegistryValue -Baseline $bl -Reader $Reader))) { $r.GPO = $(if ($r.Status -eq 'fehlt') { '' } else { 'lokal' }); $r }
}
function Get-DULocalBaselineHint {
    # Hinweise zur lokalen Vorlage (Manipulationsschutz, Benutzerteil) (testbar über Parameter)
    param([string]$Product, [Nullable[bool]]$TamperProtected, [string]$User = "$env:USERDOMAIN\$env:USERNAME")
    $h = @()
    if ($Product -eq 'Defender') {
        if ($null -eq $TamperProtected) { try { $TamperProtected = [bool](Get-MpComputerStatus -ErrorAction Stop).IsTamperProtected } catch { } }
        if ($TamperProtected) { $h += "Der Manipulationsschutz von Microsoft Defender ist an: Defender übernimmt einige Richtlinienwerte erst, wenn er in 'Windows-Sicherheit' kurz ausgeschaltet wird - sonst bleiben sie wirkungslos ($($script:DULocalDocs.Tamper))." }
    }
    if ($Product -eq 'Office') { $h += "Makro-Einstellungen sind Benutzereinstellungen (HKCU): sie gelten für das Konto, mit dem das Tool läuft ($User). Bei getrenntem Admin-Konto im Konto des Benutzers erneut ausführen." }
    $h
}
function Set-DULocalBaseline {
    <#
    .SYNOPSIS  Setzt empfohlene Einstellungen eines Produkts direkt in die Registrierung dieses Computers (HKLM\SOFTWARE\Policies,
               bei Microsoft 365 Apps auch HKCU) - das lokale Gegenstück zu Set-DUGpoBaseline. Vorher werden die alten Werte gesichert
               (Cache\AdBackup\<Zeit>\Lokal_Vorlage_<Produkt>.json, rückgängig mit Restore-DULocalBaseline).
    .EXAMPLE   Set-DULocalBaseline -Product Edge -Level Empfohlen -WhatIf
    .EXAMPLE   Set-DULocalBaseline -Product Defender -Id DEF31 -Values @{ DEF31 = 30 }   # eigener Wert, wird gemerkt (Config\Sicherheitswerte.json)
    .NOTES     Eigene Werte (-Values) werden gespeichert und sind danach Maßstab für Prüfung und erneutes Setzen (-NoSave = nur dieses Mal).
               -Force schreibt auch Einstellungen, die schon passen.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][ValidateSet('Defender', 'Office', 'Edge', 'Chrome')][string]$Product, [ValidateSet('Basis', 'Empfohlen', 'Streng')][string]$Level = 'Empfohlen',
          [string[]]$Id, [switch]$OnlyMissing, [hashtable]$Values, [switch]$Force, [switch]$NoSave, [string]$ConfigPath, [hashtable]$Config)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $ga = @{ Product = $Product; Level = $Level; Area = 'Lokal'; Config = $cfg }; if ($Id) { $ga.Id = $Id }
    $base = @(Get-DUGpoBaseline @ga)
    if ($Values) { foreach ($b in $base) { if ($Values.ContainsKey([string]$b.Id)) { $nv = ([string]$Values[[string]$b.Id]).Trim(); $err = Test-DUGpoValueInput -Type $b.Type -Value $nv; if ($err) { throw "$($b.Name): $err" }; $b.Soll = $nv } } }
    $cmp = @(Compare-DUGpoBaseline -Baseline $base -Values @(Get-DULocalRegistryValue -Baseline $base))
    $todo = @($cmp | Where-Object { -not $OnlyMissing -or $_.Status -eq 'fehlt' } | Where-Object { $Force -or $_.Status -ne 'OK' })
    $label = $script:DUGpoProducts[$Product].Label
    $hint = @(Get-DULocalBaselineHint -Product $Product)
    $save = { if ($Values -and -not $NoSave -and -not $WhatIfPreference) { $own = @{}; foreach ($b in $base) { if ($Values.ContainsKey([string]$b.Id)) { $own[[string]$b.Id] = [string]$b.Soll } }; $null = Update-DUOwnBaselineValues -Area Lokal -Values $own -Config $cfg } }
    if (-not $todo) { & $save; Write-DULog "$($label): alle gewählten Einstellungen sind auf diesem Computer bereits gesetzt." 'OK'; return [pscustomobject]@{ Count = 0; Preview = @(); Backup = $null; Hint = $hint } }
    $preview = @($todo | ForEach-Object { "$($_.Einstellung): $($_.Ist) -> $($_.Soll)$(if ($_.Quelle -eq 'eigener Wert') { ' (eigener Wert)' })$(if ($_.Status -eq 'OK') { ' (erneut)' })" })
    Write-DULog "Vorlage $label ($Level) lokal: $($preview -join '; ')"
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "$($todo.Count) Einstellung(en) $label in der Registrierung setzen")) { return [pscustomobject]@{ Count = $todo.Count; Preview = $preview; Backup = $null; Hint = $hint } }
    # Sicherung der alten Werte (auch "nicht vorhanden", damit Rückgängig sie wieder entfernt)
    $before = @(foreach ($t in $todo) {
        $kv = if ($t.RegKey) { @($t.RegKey, $t.RegName) } else { Split-DURegName $t.Schluessel }; $p = ConvertTo-DUPsRegPath $kv[0]; $old = $null; $had = $false
        try { $old = (Get-ItemProperty -LiteralPath $p -Name $kv[1] -ErrorAction Stop).($kv[1]); $had = $true } catch { }
        [pscustomobject]@{ Key = $kv[0]; ValueName = $kv[1]; Type = $t.Typ; Existed = $had; Data = $old } })
    & $save
    $bk = Save-DUAdSnapshot -Name "Lokal_Vorlage_$Product" -Object $before -Config $cfg
    $n = 0
    foreach ($t in $todo) {
        $kv = if ($t.RegKey) { @($t.RegKey, $t.RegName) } else { Split-DURegName $t.Schluessel }; $p = ConvertTo-DUPsRegPath $kv[0]
        $v = if ($t.Typ -eq 'DWord') { [int64]$t.Soll } else { [string]$t.Soll }
        try {
            if (-not (Test-Path -LiteralPath $p)) { New-Item -Path $p -Force | Out-Null }
            New-ItemProperty -LiteralPath $p -Name $kv[1] -PropertyType $t.Typ -Value $v -Force -ErrorAction Stop | Out-Null; $n++
        } catch { Write-DULog "$($t.Einstellung): $($_.Exception.Message)" 'ERROR' }
    }
    Write-DULog "Vorlage $label lokal: $n von $($todo.Count) Einstellung(en) gesetzt, Sicherung $bk. Edge/Chrome/Office übernehmen die Werte nach einem Neustart des Programms (edge://policy bzw. chrome://policy zeigt sie an)." 'OK'
    [pscustomobject]@{ Count = $n; Preview = $preview; Backup = $bk; Hint = $hint }
}
function Restore-DULocalBaseline {
    <#
    .SYNOPSIS  Macht eine lokale Sicherheitsvorlage rückgängig (Sicherung Cache\AdBackup\<Zeit>\Lokal_Vorlage_<Produkt>.json).
    .EXAMPLE   Restore-DULocalBaseline -Path 'C:\LokalUpdate\Cache\AdBackup\20261214_101500\Lokal_Vorlage_Edge.json' -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')] param([Parameter(Mandatory)][string]$Path)
    $rows = @(Read-DUJsonArray -Path $Path)
    if (-not $rows) { throw "Keine Einträge in $Path." }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "$($rows.Count) Registrierungswert(e) auf den alten Stand setzen")) { return }
    foreach ($r in $rows) {
        $p = ConvertTo-DUPsRegPath ([string]$r.Key)
        try {
            if ($r.Existed) {
                if (-not (Test-Path -LiteralPath $p)) { New-Item -Path $p -Force | Out-Null }
                New-ItemProperty -LiteralPath $p -Name $r.ValueName -PropertyType $r.Type -Value $r.Data -Force -ErrorAction Stop | Out-Null; $s = "$($r.ValueName) = $($r.Data)"
            } else { Remove-ItemProperty -LiteralPath $p -Name $r.ValueName -ErrorAction SilentlyContinue; $s = "$($r.ValueName) entfernt" }
            Write-DULog "Vorlage rückgängig: $s" 'OK'
            [pscustomobject]@{ Key = $r.Key; ValueName = $r.ValueName; Ok = $true; Step = $s }
        } catch { Write-DULog "Vorlage rückgängig $($r.ValueName): $($_.Exception.Message)" 'ERROR'; [pscustomobject]@{ Key = $r.Key; ValueName = $r.ValueName; Ok = $false; Step = $_.Exception.Message } }
    }
}

# ------------------------------ Kennwort- und Sperrrichtlinie lokal ------------------------------
function ConvertFrom-DUSecEditText {
    # Abschnitt [System Access] aus einer secedit-Exportdatei als Hashtable (testbar)
    param([string]$Text, [string]$Section = 'System Access')
    $h = @{}; $in = $false
    foreach ($l in ($Text -split "`r?`n")) {
        $t = $l.Trim()
        if ($t -match '^\[(.+)\]$') { $in = ($Matches[1] -ieq $Section); continue }
        if ($in -and $t -match '^([^=;]+?)\s*=\s*(.*)$') { $h[$Matches[1].Trim()] = $Matches[2].Trim().Trim('"') }
    }
    $h
}
function ConvertTo-DULocalPasswordPolicy {
    # [System Access]-Werte -> gleiches Objekt wie Get-DUPasswordPolicy (testbar)
    param([hashtable]$Sa)
    $i = { param($k, $d) if ($Sa.ContainsKey($k) -and [string]$Sa[$k] -match '^-?\d+$') { [int]$Sa[$k] } else { $d } }
    $max = & $i 'MaximumPasswordAge' 42
    [pscustomobject]@{ Name = 'Lokale Kennwortrichtlinie (dieser Computer)'; Type = 'Lokal'; Precedence = $null; AppliesTo = 'alle lokalen Konten'
        MinLength = (& $i 'MinimumPasswordLength' 0); History = (& $i 'PasswordHistorySize' 0); Complexity = ((& $i 'PasswordComplexity' 0) -eq 1); Reversible = ((& $i 'ClearTextPassword' 0) -eq 1)
        MaxAgeDays = $(if ($max -lt 0) { 0 } else { $max }); MinAgeDays = (& $i 'MinimumPasswordAge' 0)
        LockoutThreshold = (& $i 'LockoutBadCount' 0); LockoutMinutes = (& $i 'LockoutDuration' 10); ObservationMinutes = (& $i 'ResetLockoutCount' 10) }
}
function Invoke-DUSecEdit {
    # secedit.exe aufrufen (Windows PowerShell 5.1: native Programme nie mit 2>&1 unter Stop)
    param([string[]]$Arguments)
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $out = & secedit.exe @Arguments 2>$null; $code = $LASTEXITCODE } finally { $ErrorActionPreference = $old }
    [pscustomobject]@{ ExitCode = $code; Output = (@($out) -join ' ') }
}
function Export-DULocalSecurityPolicy {
    # exportiert die lokale Sicherheitsrichtlinie (Bereich SECURITYPOLICY) und liefert den Text der INF-Datei
    $tmp = Join-Path $env:TEMP ('lu-secpol-{0}.inf' -f [guid]::NewGuid().ToString('N'))
    try {
        $r = Invoke-DUSecEdit @('/export', '/cfg', $tmp, '/areas', 'SECURITYPOLICY', '/quiet')
        if (-not (Test-Path -LiteralPath $tmp)) { throw "secedit /export fehlgeschlagen (Code $($r.ExitCode)): $($r.Output)" }
        [IO.File]::ReadAllText($tmp)
    } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
}
function Get-DULocalPasswordPolicy {
    <#
    .SYNOPSIS  Kennwort- und Kontosperrungsrichtlinie dieses Computers (lokale Sicherheitsrichtlinie, secedit). Gleiches Format wie Get-DUPasswordPolicy.
    .EXAMPLE   Get-DULocalPasswordPolicy
    #>
    [CmdletBinding()] param([string]$Text)
    if (-not $Text) { $Text = Export-DULocalSecurityPolicy }
    ConvertTo-DULocalPasswordPolicy (ConvertFrom-DUSecEditText $Text)
}
function Get-DULocalAccountRisk {
    # Konten-Risiken der lokalen Benutzer (testbar mit -Users)
    param([object[]]$Users)
    $acc = { param($s, $ist, $level, $hint) [pscustomobject]@{ Richtlinie = 'Lokale Konten'; Einstellung = $s; Ist = $ist; Empfehlung = ''; Bewertung = $level; Hinweis = $hint } }
    $act = @($Users | Where-Object { $_.Enabled -and [string]$_.SID -notmatch '-50[134]$' })
    $nr = @($act | Where-Object { $_.PasswordRequired -eq $false -and [string]$_.PrincipalSource -ne 'MicrosoftAccount' })
    & $acc 'Aktive Konten "Kennwort nicht erforderlich"' $nr.Count $(if ($nr.Count) { 'Kritisch' } else { 'OK' }) $(if ($nr.Count) { "$(@($nr | ForEach-Object Name) -join ', ') - Kennwort setzen (Menü Benutzer)" } else { '' })
    $ne = @($act | Where-Object { $null -eq $_.PasswordExpires -and [string]$_.PrincipalSource -ne 'MicrosoftAccount' })
    & $acc 'Aktive Konten "Kennwort läuft nie ab"' $ne.Count $(if ($ne.Count) { 'Hinweis' } else { 'OK' }) $(if ($ne.Count) { "$(@($ne | ForEach-Object Name) -join ', ') (in Ordnung bei langen, einzigartigen Kennwörtern)" } else { '' })
}
function Test-DULocalPasswordPolicy {
    <#
    .SYNOPSIS  Prüft die lokale Kennwort-/Sperrrichtlinie gegen Microsoft-Baseline, BSI-Orientierung oder eigene Werte, dazu Konten-Risiken.
    .EXAMPLE   Test-DULocalPasswordPolicy -Profile BSI | Format-Table Einstellung, Ist, Empfehlung, Bewertung -Wrap
    #>
    [CmdletBinding()] param([ValidateSet('Microsoft', 'BSI', 'Eigene')][string]$Profile = 'Microsoft', [hashtable]$Values, [object]$Policy, [object[]]$Users)
    if (-not $Values -and $Profile -eq 'Eigene') { $sv = Get-DUPasswordSaved -Area LokalKennwort; if ($sv -and $sv.Werte.Count) { $Values = $sv.Werte } }
    if ($Values) { $Profile = 'Eigene' } elseif ($Profile -eq 'Eigene') { throw 'Noch keine eigenen Werte gespeichert: bitte -Values angeben (z. B. @{ MinLength = 12; LockoutThreshold = 10 }).' }
    if (-not $Policy) { $Policy = Get-DULocalPasswordPolicy }
    Test-DUPasswordPolicyValues $Policy $(if ($Values) { Get-DUPasswordCustomBaseline $Values } else { Get-DUPasswordBaseline $Profile })
    if ($null -eq $Users) { $Users = @(try { Get-LocalUser -ErrorAction Stop } catch { }) }
    if (@($Users).Count) { Get-DULocalAccountRisk -Users $Users }
}
function Get-DULocalPasswordIni {
    # Werte -> [System Access]-Schlüssel (testbar)
    param([hashtable]$Values)
    $map = @{ MinLength = 'MinimumPasswordLength'; History = 'PasswordHistorySize'; Complexity = 'PasswordComplexity'; MaxAgeDays = 'MaximumPasswordAge'; MinAgeDays = 'MinimumPasswordAge'
              LockoutThreshold = 'LockoutBadCount'; LockoutMinutes = 'LockoutDuration'; ObservationMinutes = 'ResetLockoutCount' }
    $ini = @{}
    foreach ($k in $Values.Keys) { if (-not $map.ContainsKey($k)) { continue }; $ini[$map[$k]] = $(if ($k -eq 'Complexity') { [int][bool]$Values[$k] } elseif ($k -eq 'MaxAgeDays' -and [int]$Values[$k] -eq 0) { -1 } else { [int]$Values[$k] }) }
    # Sperrdauer/Zähler gibt es nur bei aktiver Sperre
    if ($ini.ContainsKey('LockoutBadCount') -and [int]$ini.LockoutBadCount -eq 0) { $ini.Remove('LockoutDuration'); $ini.Remove('ResetLockoutCount') }
    $ini.ClearTextPassword = 0
    $ini
}
function Set-DULocalPasswordPolicy {
    <#
    .SYNOPSIS  Lokale Kennwort-/Sperrrichtlinie setzen (secedit /configure). Vorher wird die aktuelle Richtlinie gesichert
               (Cache\AdBackup\<Zeit>\Lokal_Kennwortrichtlinie.inf, rückgängig mit Restore-DULocalPasswordPolicy).
    .EXAMPLE   Set-DULocalPasswordPolicy -Profile Microsoft -WhatIf
    .EXAMPLE   Set-DULocalPasswordPolicy -Values @{ MinLength = 12; LockoutThreshold = 10 }
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([ValidateSet('Microsoft', 'BSI')][string]$Profile, [hashtable]$Values, [string]$ConfigPath, [hashtable]$Config)
    $v = @{}
    if ($Profile) { $b = Get-DUPasswordBaseline $Profile; foreach ($k in $script:DUPwdKeys) { $v[$k] = $b[$k] } }
    if ($Values) { $err = @(Test-DUPasswordValueInput $Values); if ($err) { throw ($err -join ' ') }; foreach ($k in $script:DUPwdKeys) { if ($Values.ContainsKey($k) -and $null -ne $Values[$k]) { $v[$k] = $Values[$k] } } }
    if (-not $v.Count) { throw 'Keine Werte angegeben (-Profile oder -Values).' }
    $text = Export-DULocalSecurityPolicy
    $r = Set-DUIniValues -Text $text -Section 'System Access' -Values (Get-DULocalPasswordIni $v)
    $relax = ($v.ContainsKey('MinLength') -and [int]$v.MinLength -gt 14)
    $preview = if ($r.Changes) { ($r.Changes | ForEach-Object { "$($_.Key): $($_.Old) -> $($_.New)" }) -join '; ' } else { 'keine Änderung' }
    Write-DULog "Lokale Kennwortrichtlinie Vorschau: $preview"
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $remember = { Save-DUPasswordSaved -Area LokalKennwort -Profil $(if ($Profile -and -not $Values) { $Profile } else { 'Eigene' }) -Werte $v -Config $cfg }
    if (-not $r.Changes) { if (-not $WhatIfPreference) { & $remember }; return [pscustomobject]@{ Changed = $false; Preview = $preview; Backup = $null } }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Lokale Kennwortrichtlinie ändern: $preview")) { return [pscustomobject]@{ Changed = $false; Preview = $preview; Backup = $null } }
    $bdir = Join-Path (Join-Path (Get-DUVulnCacheDir $cfg) 'AdBackup') (Get-Date -Format 'yyyyMMdd_HHmmss')
    New-Item -ItemType Directory -Path $bdir -Force | Out-Null
    $bk = Join-Path $bdir 'Lokal_Kennwortrichtlinie.inf'
    [IO.File]::WriteAllText($bk, $text, [Text.Encoding]::Unicode)
    if ($relax) { $sam = 'HKLM:\SYSTEM\CurrentControlSet\Control\SAM'; New-ItemProperty -Path $sam -Name RelaxMinimumPasswordLengthLimits -PropertyType DWord -Value 1 -Force | Out-Null }
    Set-DULocalSecurityInf -Text $r.Text
    & $remember
    Write-DULog "Lokale Kennwortrichtlinie geändert ($preview), Sicherung $bk" 'OK'
    [pscustomobject]@{ Changed = $true; Preview = $preview; Backup = $bk }
}
function Set-DULocalSecurityInf {
    # INF-Text mit secedit /configure übernehmen (nur Bereich SECURITYPOLICY)
    param([Parameter(Mandatory)][string]$Text)
    $id = [guid]::NewGuid().ToString('N')
    $inf = Join-Path $env:TEMP "lu-secpol-$id.inf"; $db = Join-Path $env:TEMP "lu-secpol-$id.sdb"
    try {
        [IO.File]::WriteAllText($inf, $Text, [Text.Encoding]::Unicode)
        $r = Invoke-DUSecEdit @('/configure', '/db', $db, '/cfg', $inf, '/areas', 'SECURITYPOLICY', '/quiet')
        if ($r.ExitCode -ne 0) { throw "secedit /configure meldet Code $($r.ExitCode): $($r.Output) (Details: %windir%\security\logs\scesrv.log)" }
    } finally { Remove-Item -LiteralPath $inf, $db, "$db.jfm" -Force -ErrorAction SilentlyContinue }
}
function Restore-DULocalPasswordPolicy {
    <#
    .SYNOPSIS  Setzt die lokale Kennwortrichtlinie auf eine Sicherung zurück (Lokal_Kennwortrichtlinie.inf aus Set-DULocalPasswordPolicy).
    .EXAMPLE   Restore-DULocalPasswordPolicy -Path 'C:\LokalUpdate\Cache\AdBackup\20261214_101500\Lokal_Kennwortrichtlinie.inf' -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')] param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw "Sicherung nicht gefunden: $Path" }
    $text = [IO.File]::ReadAllText($Path)
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Lokale Kennwortrichtlinie aus $Path wiederherstellen")) { return }
    Set-DULocalSecurityInf -Text $text
    Write-DULog "Lokale Kennwortrichtlinie aus $Path wiederhergestellt." 'OK'
}

# ------------------------------ Lokale Benutzer und Administratoren ------------------------------
$script:DUAdminsSid = 'S-1-5-32-544'
function Get-DULocalAdminSid {
    # SIDs der Mitglieder der lokalen Gruppe Administratoren (sprachunabhängig über die SID der Gruppe)
    try { return @(Get-LocalGroupMember -SID $script:DUAdminsSid -ErrorAction Stop | ForEach-Object { [string]$_.SID.Value }) } catch { }
    # Ausweichweg (Get-LocalGroupMember scheitert z. B. an verwaisten Mitgliedern): ADSI
    try {
        $gn = (New-Object Security.Principal.SecurityIdentifier $script:DUAdminsSid).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
        $g = [ADSI]"WinNT://./$gn,group"
        @($g.Invoke('Members') | ForEach-Object { $b = $_.GetType().InvokeMember('objectSid', 'GetProperty', $null, $_, $null); (New-Object Security.Principal.SecurityIdentifier ($b, 0)).Value })
    } catch { @() }
}
function Get-DULocalAccount {
    <#
    .SYNOPSIS  Lokale Benutzerkonten dieses Computers mit Bewertung: Administrator ja/nein, letzte Anmeldung, Kennwort, Gast-/eingebautes Konto,
               inaktive Konten (nur Vorschlag - es wird NIE selbstständig deaktiviert).
    .PARAMETER StaleDays  Ab so vielen Tagen ohne Anmeldung gilt ein aktives Konto als inaktiv (Standard AdHealth.StaleDays bzw. 90).
    .EXAMPLE   Get-DULocalAccount | Format-Table Ampel, Name, Admin, Aktiv, LetzteAnmeldung, Hinweis -AutoSize
    #>
    [CmdletBinding()] param([int]$StaleDays = 0, [object[]]$Users, [string[]]$AdminSids, [datetime]$Now = (Get-Date), [string]$ConfigPath, [hashtable]$Config)
    if ($StaleDays -le 0) { $StaleDays = 90; try { $c = Get-DUConfigOrDefault $Config $ConfigPath; if ($c.AdHealth -and [int]$c.AdHealth.StaleDays -gt 0) { $StaleDays = [int]$c.AdHealth.StaleDays } } catch { } }
    if ($null -eq $Users) { $Users = @(Get-LocalUser -ErrorAction Stop) }
    if ($null -eq $AdminSids) { $AdminSids = @(Get-DULocalAdminSid) }
    $enabledAdmins = @($Users | Where-Object { $_.Enabled -and $AdminSids -contains [string]$_.SID })
    foreach ($u in @($Users)) {
        $sid = [string]$u.SID; $isAdm = $AdminSids -contains $sid
        $last = $null; try { if ($u.LastLogon) { $last = [datetime]$u.LastLogon } } catch { }
        $days = if ($last) { [int]($Now - $last).TotalDays } else { $null }
        $amp = 'Grün'; $hint = 'In Ordnung.'; $vor = ''; $sys = $false
        if ($sid -match '-50[34]$') { $amp = 'Info'; $hint = 'Systemkonto von Windows (DefaultAccount/WDAGUtilityAccount) - nicht ändern.'; $sys = $true }
        elseif ($sid -match '-501$') { if ($u.Enabled) { $amp = 'Rot'; $hint = 'Gastkonto ist aktiv: deaktivieren.'; $vor = 'Deaktivieren' } else { $hint = 'Gastkonto deaktiviert - richtig so.' } }
        elseif ($sid -match '-500$') {
            if ($u.Enabled) { $amp = 'Gelb'; $hint = 'Eingebautes Konto Administrator ist aktiv: besser deaktivieren und ein eigenes, benanntes Admin-Konto verwenden (Ziel bekannter Angriffe).'; $vor = 'Deaktivieren' }
            else { $hint = 'Eingebautes Administrator-Konto deaktiviert - richtig so.' }
        }
        elseif ($u.Enabled) {
            if ($u.PasswordRequired -eq $false -and [string]$u.PrincipalSource -ne 'MicrosoftAccount') { $amp = 'Rot'; $hint = 'Kein Kennwort erforderlich: Kennwort setzen.'; $vor = 'Kennwort setzen' }
            elseif ($null -eq $last) { $amp = 'Gelb'; $hint = 'Aktiv, aber noch nie angemeldet: wird das Konto gebraucht? (nur Vorschlag)'; $vor = 'Prüfen' }
            elseif ($days -gt $StaleDays) { $amp = 'Gelb'; $hint = "Seit $days Tagen nicht angemeldet (Grenze $StaleDays): deaktivieren, wenn nicht mehr gebraucht (nur Vorschlag)."; $vor = 'Deaktivieren' }
            if ($isAdm -and $amp -eq 'Grün' -and $enabledAdmins.Count -ge 1) { $amp = 'Info'; $hint = 'Administrator: für die tägliche Arbeit ein Standardkonto nutzen und dieses Konto nur zum Verwalten (Microsoft-Empfehlung).' }
        }
        else { $hint = 'deaktiviert' }
        [pscustomobject]@{ Ampel = $amp; Name = [string]$u.Name; Vollname = [string]$u.FullName; Aktiv = [bool]$u.Enabled; Admin = $isAdm
            Art = $(if ([string]$u.PrincipalSource -eq 'MicrosoftAccount') { 'Microsoft-Konto' } elseif ($sys) { 'System' } else { 'Lokal' })
            LetzteAnmeldung = $(if ($last) { $last.ToString('dd.MM.yyyy HH:mm') } else { 'nie' }); Tage = $days
            KennwortGesetzt = $(try { if ($u.PasswordLastSet) { ([datetime]$u.PasswordLastSet).ToString('dd.MM.yyyy') } else { '' } } catch { '' })
            KennwortLaeuftAb = $(try { if ($u.PasswordExpires) { ([datetime]$u.PasswordExpires).ToString('dd.MM.yyyy') } else { 'nie' } } catch { 'nie' })
            Beschreibung = [string]$u.Description; SID = $sid; Hinweis = $hint; Vorschlag = $vor; Systemkonto = ($sys -or $sid -match '-50[01]$')
            Doku = $(if ($isAdm) { $script:DULocalDocs.StdUser } else { $script:DULocalDocs.LocalAccounts }) }
    }
}
function Assert-DULocalAdminRemains {
    # verhindert, dass das letzte aktive Admin-Konto deaktiviert/entfernt wird (testbar)
    param([string]$Name, [object[]]$Users, [string[]]$AdminSids)
    if ($null -eq $Users) { $Users = @(Get-LocalUser) }
    if ($null -eq $AdminSids) { $AdminSids = @(Get-DULocalAdminSid) }
    $left = @($Users | Where-Object { $_.Enabled -and $AdminSids -contains [string]$_.SID -and $_.Name -ne $Name })
    if (-not $left.Count) { throw "'$Name' ist das letzte aktive Administrator-Konto - vorher ein anderes Admin-Konto anlegen oder aktivieren." }
}
function Get-DULocalUserObject([string]$Name) {
    $u = Get-LocalUser -Name $Name -ErrorAction Stop
    if ([string]$u.SID -match '-50[34]$') { throw "'$Name' ist ein Systemkonto von Windows und wird nicht geändert." }
    $u
}
function New-DULocalAccount {
    <#
    .SYNOPSIS  Legt ein lokales Benutzerkonto an (Standardbenutzer oder Administrator). Ohne -Password wird ein sicheres Startkennwort erzeugt
               und EINMAL zurückgegeben (nicht protokolliert); bei der ersten Anmeldung muss es geändert werden.
    .EXAMPLE   New-DULocalAccount -Name 'mmuster' -FullName 'Max Muster'
    .EXAMPLE   New-DULocalAccount -Name 'Verwaltung' -Admin
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param([Parameter(Mandatory)][string]$Name, [string]$FullName, [string]$Description, [switch]$Admin, [securestring]$Password, [switch]$NoChangeAtLogon)
    if ($Name -notmatch '^[^\\/\[\]:;|=,+*?<>"@]{1,20}$') { throw "Ungültiger Kontoname '$Name' (max. 20 Zeichen, keine Sonderzeichen \ / [ ] : ; | = , + * ? < > `" @)." }
    if (@(Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $Name }).Count) { throw "Das Konto '$Name' gibt es schon." }
    if (-not $PSCmdlet.ShouldProcess($Name, "Lokales Konto anlegen$(if ($Admin) { ' (Administrator)' } else { ' (Standardbenutzer)' })")) { return }
    $plain = $null
    if (-not $Password) { $plain = New-DUPassword 16; $Password = ConvertTo-SecureString $plain -AsPlainText -Force }
    $p = @{ Name = $Name; Password = $Password; ErrorAction = 'Stop' }
    if ($FullName) { $p.FullName = $FullName }; if ($Description) { $p.Description = $Description }
    $u = New-LocalUser @p
    # Mitglied der lokalen Gruppe Benutzer (S-1-5-32-545) bzw. Administratoren (S-1-5-32-544) - über SIDs, sprachunabhängig
    try { Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $u.SID -ErrorAction Stop } catch { if ($_.Exception.Message -notmatch '(?i)already|bereits') { Write-DULog "$Name : Gruppe Benutzer: $($_.Exception.Message)" 'WARN' } }
    if ($Admin) { Add-LocalGroupMember -SID $script:DUAdminsSid -Member $u.SID -ErrorAction Stop }
    if (-not $NoChangeAtLogon) {
        # "Kennwort bei der nächsten Anmeldung ändern" gibt es nur über ADSI
        try { $a = [ADSI]"WinNT://./$Name,user"; $a.PasswordExpired = 1; $a.SetInfo() } catch { Write-DULog "$Name : Kennwortänderung bei Anmeldung nicht gesetzt: $($_.Exception.Message)" 'WARN' }
    }
    Write-DULog "Lokales Konto $Name angelegt$(if ($Admin) { ' (Administrator)' })." 'OK'
    [pscustomobject]@{ Name = $Name; Admin = [bool]$Admin; Password = $plain; MustChange = (-not $NoChangeAtLogon) }
}
function Set-DULocalAccountEnabled {
    <#
    .SYNOPSIS  Lokales Konto aktivieren oder deaktivieren (Sicherung des Zustands vorher). Das letzte aktive Admin-Konto wird nie deaktiviert.
    .EXAMPLE   Set-DULocalAccountEnabled -Name Gast -Enabled $false
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string[]]$Name, [Parameter(Mandatory)][bool]$Enabled, [string]$ConfigPath, [hashtable]$Config)
    foreach ($n in $Name) {
        $u = Get-DULocalUserObject $n
        if ($u.Enabled -eq $Enabled) { Write-DULog "$n ist bereits $(if ($Enabled) { 'aktiv' } else { 'deaktiviert' })."; continue }
        if (-not $Enabled) { Assert-DULocalAdminRemains -Name $n }
        if ($n -eq $env:USERNAME -and -not $Enabled) { throw "'$n' ist das angemeldete Konto und wird nicht deaktiviert." }
        if (-not $PSCmdlet.ShouldProcess($n, $(if ($Enabled) { 'Konto aktivieren' } else { 'Konto deaktivieren' }))) { continue }
        $cfg = Get-DUConfigOrDefault $Config $ConfigPath
        $bk = Save-DUAdSnapshot -Name "Lokal_Konto_$n" -Object ([pscustomobject]@{ Name = $n; SID = [string]$u.SID; Enabled = [bool]$u.Enabled }) -Config $cfg
        if ($Enabled) { Enable-LocalUser -SID $u.SID -ErrorAction Stop } else { Disable-LocalUser -SID $u.SID -ErrorAction Stop }
        Write-DULog "Lokales Konto $n $(if ($Enabled) { 'aktiviert' } else { 'deaktiviert' }) (Sicherung $bk)." 'OK'
        [pscustomobject]@{ Name = $n; Enabled = $Enabled; Backup = $bk }
    }
}
function Set-DULocalAdminMembership {
    <#
    .SYNOPSIS  Konto in die lokale Gruppe Administratoren aufnehmen oder daraus entfernen (über die SID der Gruppe, sprachunabhängig).
               Das letzte aktive Admin-Konto wird nie entfernt.
    .EXAMPLE   Set-DULocalAdminMembership -Name mmuster -Admin $false
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][bool]$Admin)
    $u = Get-DULocalUserObject $Name
    $is = @(Get-DULocalAdminSid) -contains [string]$u.SID
    if ($is -eq $Admin) { Write-DULog "$Name ist bereits $(if ($Admin) { '' } else { 'kein ' })Administrator."; return }
    if (-not $Admin) { Assert-DULocalAdminRemains -Name $Name; if ($Name -eq $env:USERNAME) { Write-Warning "Sie entfernen Ihre eigenen Adminrechte - wirksam ab der nächsten Anmeldung." } }
    if (-not $PSCmdlet.ShouldProcess($Name, $(if ($Admin) { 'zum Administrator machen' } else { 'Adminrechte entfernen (wird Standardbenutzer)' }))) { return }
    if ($Admin) { Add-LocalGroupMember -SID $script:DUAdminsSid -Member $u.SID -ErrorAction Stop }
    else {
        Remove-LocalGroupMember -SID $script:DUAdminsSid -Member $u.SID -ErrorAction Stop
        try { Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $u.SID -ErrorAction Stop } catch { }
    }
    Write-DULog "Lokales Konto ${Name}: $(if ($Admin) { 'jetzt Administrator' } else { 'Adminrechte entfernt' }) (wirksam ab der nächsten Anmeldung)." 'OK'
    [pscustomobject]@{ Name = $Name; Admin = $Admin }
}
function Reset-DULocalAccountPassword {
    <#
    .SYNOPSIS  Neues Kennwort für ein lokales Konto (nicht für Microsoft-Konten). Ohne -Password wird eines erzeugt und EINMAL zurückgegeben.
    .EXAMPLE   Reset-DULocalAccountPassword -Name mmuster
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$Name, [securestring]$Password, [switch]$NoChangeAtLogon)
    $u = Get-DULocalUserObject $Name
    if ([string]$u.PrincipalSource -eq 'MicrosoftAccount') { throw "'$Name' ist ein Microsoft-Konto: Kennwort unter account.microsoft.com ändern." }
    if (-not $PSCmdlet.ShouldProcess($Name, 'Neues Kennwort setzen')) { return }
    $plain = $null
    if (-not $Password) { $plain = New-DUPassword 16; $Password = ConvertTo-SecureString $plain -AsPlainText -Force }
    Set-LocalUser -SID $u.SID -Password $Password -ErrorAction Stop
    if (-not $NoChangeAtLogon -and $Name -ne $env:USERNAME) { try { $a = [ADSI]"WinNT://./$Name,user"; $a.PasswordExpired = 1; $a.SetInfo() } catch { } }
    Write-DULog "Lokales Konto ${Name}: neues Kennwort gesetzt." 'OK'
    [pscustomobject]@{ Name = $Name; Password = $plain; MustChange = (-not $NoChangeAtLogon -and $Name -ne $env:USERNAME) }
}
function Remove-DULocalAccount {
    <#
    .SYNOPSIS  Löscht ein lokales Konto (nicht eingebaute Konten, nicht das angemeldete, nie das letzte Admin-Konto). Das Benutzerprofil
               (C:\Users\<Name>) bleibt erhalten. Vorher Sicherung der Kontodaten.
    .EXAMPLE   Remove-DULocalAccount -Name altkonto -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$Name, [string]$ConfigPath, [hashtable]$Config)
    $u = Get-DULocalUserObject $Name
    if ([string]$u.SID -match '-50[01]$') { throw "'$Name' ist ein eingebautes Konto (Administrator/Gast) und wird nur deaktiviert, nicht gelöscht." }
    if ($Name -eq $env:USERNAME) { throw "'$Name' ist das angemeldete Konto und wird nicht gelöscht." }
    $admins = @(Get-DULocalAdminSid)
    if ($admins -contains [string]$u.SID) { Assert-DULocalAdminRemains -Name $Name -AdminSids $admins }
    if (-not $PSCmdlet.ShouldProcess($Name, 'Lokales Konto löschen (Profilordner bleibt)')) { return }
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $bk = Save-DUAdSnapshot -Name "Lokal_Konto_geloescht_$Name" -Object ([pscustomobject]@{ Name = $Name; FullName = [string]$u.FullName; Description = [string]$u.Description; SID = [string]$u.SID; Enabled = [bool]$u.Enabled; Admin = ($admins -contains [string]$u.SID) }) -Config $cfg
    Remove-LocalUser -SID $u.SID -ErrorAction Stop
    Write-DULog "Lokales Konto $Name gelöscht (Daten $bk; Profilordner bleibt erhalten)." 'OK'
    [pscustomobject]@{ Name = $Name; Removed = $true; Backup = $bk }
}

# ------------------------------ Lokale Drucker ------------------------------
function Get-DUPortKind([string]$Port, [string]$Monitor = '') {
    # Art des Druckeranschlusses (testbar)
    if ($Port -match '^WSD' -or $Monitor -match 'WSD') { 'WSD (automatisch)' }
    elseif ($Port -match '^USB|^DOT4') { 'USB' }
    elseif ($Port -match '^(LPT|COM)\d') { 'Lokal (LPT/COM)' }
    elseif ($Port -match '^(PORTPROMPT|FILE|nul):?$|\.(pdf|xps|prn)$' -or $Port -match '^PORTPROMPT') { 'Datei / virtuell' }
    elseif ($Port -match '^\\\\') { 'Netzwerkfreigabe' }
    elseif ($Port -match '^(IP_)?\d{1,3}(\.\d{1,3}){3}' -or $Monitor -match 'TCP') { 'TCP/IP' }
    else { 'Sonstiger' }
}
function Get-DULocalPrinterFindings {
    # Bewertung der lokalen Drucker (testbar)
    param([object[]]$Printers, [object[]]$Drivers, [int]$DriverAgeYears = 4, [datetime]$Now = (Get-Date))
    $drv = @{}; foreach ($d in @($Drivers)) { $drv[[string]$d.Name] = $d }
    foreach ($p in @($Printers)) {
        $kind = Get-DUPortKind ([string]$p.PortName) ([string]$p.PortMonitor)
        $d = $drv[[string]$p.DriverName]
        $hints = @(); $amp = 'Grün'
        $virtual = ($kind -eq 'Datei / virtuell' -or [string]$p.DriverName -match '(?i)Microsoft (Print To PDF|XPS)|OneNote|Fax')
        if ([string]$p.PrinterStatus -match '(?i)error|offline|paperjam|nopaper|fehler') { $amp = 'Gelb'; $hints += "Status: $($p.PrinterStatus)" }
        if ([int]$p.Jobs -gt 0) { $hints += "$($p.Jobs) Auftrag/Aufträge in der Warteschlange" }
        if ($kind -like 'WSD*') { if ($amp -eq 'Grün') { $amp = 'Info' }; $hints += 'WSD-Anschluss: bei Aussetzern feste IP im Drucker vergeben und einen TCP/IP-Anschluss verwenden.' }
        if ($p.Shared -and -not $virtual) { if ($amp -eq 'Grün') { $amp = 'Info' }; $hints += "Freigegeben als '$($p.ShareName)': auf einem Einzelplatz meist nicht nötig." }
        if ($d -and $d.Date) { try { $age = [int](($Now - [datetime]$d.Date).TotalDays / 365); if ($age -ge $DriverAgeYears -and -not $virtual) { if ($amp -eq 'Grün') { $amp = 'Info' }; $hints += "Treiber ist $age Jahre alt: beim Hersteller nach aktuellem Treiber suchen." } } catch { } }
        [pscustomobject]@{ Ampel = $amp; Name = [string]$p.Name; Treiber = [string]$p.DriverName; Treiberversion = $(if ($d) { [string]$d.Version } else { '' })
            Treiberdatum = $(if ($d -and $d.Date) { try { ([datetime]$d.Date).ToString('dd.MM.yyyy') } catch { '' } } else { '' })
            Anschluss = [string]$p.PortName; Art = $kind; Freigegeben = [bool]$p.Shared; Standard = [bool]$p.Default; Status = [string]$p.PrinterStatus; Auftraege = [int]$p.Jobs
            Virtuell = $virtual; Hinweis = $(if ($hints) { $hints -join ' ' } else { 'In Ordnung.' }); Doku = $script:DULocalDocs.Printers }
    }
}
function Get-DULocalPrinter {
    <#
    .SYNOPSIS  Drucker dieses Computers mit Treiber, Anschluss, Status, Warteschlange und Hinweisen (Ampel).
    .EXAMPLE   Get-DULocalPrinter | Format-Table Ampel, Name, Art, Treiber, Hinweis -AutoSize
    #>
    [CmdletBinding()] param([string]$ConfigPath, [hashtable]$Config)
    $age = 4; try { $c = Get-DUConfigOrDefault $Config $ConfigPath; if ($c.PrinterHealth -and [int]$c.PrinterHealth.DriverAgeYears -gt 0) { $age = [int]$c.PrinterHealth.DriverAgeYears } } catch { }
    $def = ''; try { $def = [string](@(Get-CimInstance Win32_Printer -Filter 'Default=TRUE' -ErrorAction Stop)[0].Name) } catch { }
    $ports = @{}; foreach ($pt in @(Get-PrinterPort -ErrorAction SilentlyContinue)) { $ports[[string]$pt.Name] = [string]$pt.PortMonitor }
    $prn = @(foreach ($p in @(Get-Printer -ErrorAction Stop)) {
        $jobs = 0; try { $jobs = @(Get-PrintJob -PrinterName $p.Name -ErrorAction Stop).Count } catch { }
        [pscustomobject]@{ Name = $p.Name; DriverName = $p.DriverName; PortName = $p.PortName; PortMonitor = $ports[[string]$p.PortName]; Shared = [bool]$p.Shared; ShareName = $p.ShareName
            PrinterStatus = [string]$p.PrinterStatus; Jobs = $jobs; Default = ($p.Name -eq $def) } })
    $drv = @(Get-PrinterDriver -ErrorAction SilentlyContinue | ForEach-Object { $dt = $null; try { $dt = [datetime]::FromFileTime([int64]$_.DriverDate) } catch { }; [pscustomobject]@{ Name = $_.Name; Version = $_.DriverVersion; Date = $dt } })
    Get-DULocalPrinterFindings -Printers $prn -Drivers $drv -DriverAgeYears $age
}
function Remove-DULocalPrinter {
    <#
    .SYNOPSIS  Entfernt einen Drucker von diesem Computer (Einstellungen werden vorher gesichert). Treiber und Anschluss bleiben.
    .EXAMPLE   Remove-DULocalPrinter -Name 'Alter Drucker' -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')] param([Parameter(Mandatory)][string]$Name, [string]$ConfigPath, [hashtable]$Config)
    $p = Get-Printer -Name $Name -ErrorAction Stop
    if (-not $PSCmdlet.ShouldProcess($Name, 'Drucker entfernen')) { return }
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $bk = Save-DUAdSnapshot -Name "Lokal_Drucker_$Name" -Object ($p | Select-Object Name, DriverName, PortName, Shared, ShareName, Location, Comment) -Config $cfg
    Remove-Printer -Name $Name -ErrorAction Stop
    Write-DULog "Drucker $Name entfernt (Einstellungen gesichert: $bk)." 'OK'
    [pscustomobject]@{ Name = $Name; Removed = $true; Backup = $bk }
}
function Clear-DULocalPrintQueue {
    <# .SYNOPSIS  Löscht alle Aufträge in der Warteschlange eines Druckers (hängende Druckaufträge). #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')] param([Parameter(Mandatory)][string]$Name)
    $jobs = @(Get-PrintJob -PrinterName $Name -ErrorAction Stop)
    if (-not $jobs.Count) { Write-DULog "$Name : keine Aufträge in der Warteschlange."; return }
    if (-not $PSCmdlet.ShouldProcess($Name, "$($jobs.Count) Druckauftrag/-aufträge löschen")) { return }
    foreach ($j in $jobs) { try { Remove-PrintJob -InputObject $j -ErrorAction Stop } catch { Write-DULog "$Name : Auftrag $($j.Id): $($_.Exception.Message)" 'WARN' } }
    Write-DULog "$Name : $($jobs.Count) Auftrag/Aufträge gelöscht." 'OK'
}
function Remove-DULocalUnusedPrinterDriver {
    <#
    .SYNOPSIS  Entfernt Druckertreiber, die kein Drucker mehr verwendet (eingebaute Microsoft-Treiber bleiben). Vorschau mit -WhatIf.
    .EXAMPLE   Remove-DULocalUnusedPrinterDriver -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')] param()
    $used = @(Get-Printer -ErrorAction Stop | ForEach-Object { [string]$_.DriverName })
    foreach ($d in @(Get-PrinterDriver -ErrorAction Stop | Where-Object { $used -notcontains [string]$_.Name -and [string]$_.Name -notmatch '(?i)^Microsoft|Remote Desktop|OneNote' })) {
        if (-not $PSCmdlet.ShouldProcess($d.Name, 'Unbenutzten Druckertreiber entfernen')) { continue }
        try { Remove-PrinterDriver -Name $d.Name -ErrorAction Stop; Write-DULog "Druckertreiber $($d.Name) entfernt." 'OK'; [pscustomobject]@{ Name = $d.Name; Removed = $true; Error = '' } }
        catch { Write-DULog "Druckertreiber $($d.Name): $($_.Exception.Message)" 'WARN'; [pscustomobject]@{ Name = $d.Name; Removed = $false; Error = $_.Exception.Message } }
    }
}

# ------------------------------ Geräteprüfung: Bewertung für Einzelplätze ------------------------------
function Update-DULokalDeviceFindings {
    # Passt die Befunde der Geräteprüfung an Einzelplätze ohne Domäne an (LAPS/Zeitquelle/Domänenhinweise) (testbar)
    param([object[]]$Findings)
    foreach ($f in @($Findings)) {
        switch ([string]$f.Id) {
            'G11' { $f.Ampel = 'Info'; $f.Wert = 'ohne Domäne kein LAPS'; $f.Empfehlung = 'Einzelplatz: Windows LAPS braucht Active Directory oder Microsoft Entra ID. Das Kennwort des Admin-Kontos lang, einzigartig und sicher verwahrt halten (Kennwort-Manager).'; $f.Fix = '' }
            'G12' { if ($f.Ampel -ne 'Grün') { $f.Empfehlung = 'Eingebautes Administrator-Konto deaktivieren und ein eigenes, benanntes Admin-Konto verwenden (Menü Benutzer).' } }
            'G21' { $ts = [string]$f.Wert
                    if ($ts -match '(?i)Local CMOS|Lokale CMOS|Free-running|Freilaufend') { $f.Ampel = 'Gelb'; $f.Empfehlung = 'Keine Zeitquelle: in den Einstellungen "Uhrzeit automatisch festlegen" einschalten (time.windows.com).' }
                    else { $f.Ampel = 'Grün'; $f.Empfehlung = 'In Ordnung (Einzelplatz: Internet-Zeitserver).' }
                    $f.Fix = '' }
        }
        foreach ($p in 'Empfehlung', 'Wert') { if ($f.PSObject.Properties[$p] -and $f.$p -is [string]) { $f.$p = $f.$p -replace 'über DomainUpdate', "mit dem $script:DUProductName" -replace '\(Menü Sicherheit -> LAPS\)', '' } }
        $f
    }
}

# ------------------------------ Windows Update reparieren ------------------------------
$script:DUWuDocs = @{
    Troubleshoot = 'https://learn.microsoft.com/en-us/troubleshoot/windows-client/installing-updates-features-roles/troubleshoot-windows-update-issues'
    Reset        = 'https://learn.microsoft.com/en-us/troubleshoot/windows-client/installing-updates-features-roles/additional-resources-for-windows-update'
    Dism         = 'https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/repair-a-windows-image'
    Sfc          = 'https://support.microsoft.com/windows/using-system-file-checker-in-windows-365e0031-36b1-6031-f804-8fd86e0ef4ca'
    Policies     = 'https://learn.microsoft.com/en-us/windows/deployment/update/waas-wu-settings'
    Errors       = 'https://learn.microsoft.com/en-us/troubleshoot/windows-client/installing-updates-features-roles/common-windows-update-errors'
    Winget       = 'https://learn.microsoft.com/en-us/windows/package-manager/winget/source'
    Space        = 'https://support.microsoft.com/windows/free-up-drive-space-in-windows-85529ccb-c365-490d-b548-831022bc9b32'
    Reinstall    = 'https://support.microsoft.com/windows/497ac6da-7cac-4641-82a5-f50398d879a0'
}
$script:DUWuSteps = [ordered]@{
    Services    = 'Update-Dienste (Windows Update, BITS, Kryptografie, Update Orchestrator, Windows Modules Installer) wieder auf Standard-Starttyp setzen und starten.'
    ClearCache  = 'Update-Cache leeren: Dienste stoppen, SoftwareDistribution und catroot2 umbenennen (.old-<Zeit>), Dienste starten. Bereits geladene Updates werden neu geladen.'
    Dism        = 'Komponentenspeicher reparieren: DISM /Online /Cleanup-Image /RestoreHealth (dauert 10-30 Minuten, lädt Reparaturdateien von Windows Update).'
    Sfc         = 'Systemdateien prüfen und reparieren: sfc /scannow (dauert 5-15 Minuten; nach DISM ausführen).'
    WingetReset = 'winget-Quellen zurücksetzen und neu laden (als SYSTEM, wie beim Update-Lauf).'
    WsusPolicy  = 'Alte WSUS-/Update-Sperren aus Richtlinien entfernen (z. B. Reste einer früheren Domäne: WUServer, UseWUServer, DoNotConnectToWindowsUpdateInternetLocations, DisableWindowsUpdateAccess). Alte Werte werden gesichert.'
}
$script:DUWuHealthBlock = {
    $o = [ordered]@{ Name = $env:COMPUTERNAME; Services = @(); RebootPending = $false; LastSearch = $null; LastInstall = $null; CacheGB = $null; FreeGB = $null; FreePercent = $null
                     Policies = [ordered]@{}; Failures = 0; LastFailure = ''; Winget = $false; Busy = $false }
    foreach ($n in 'wuauserv', 'bits', 'cryptsvc', 'UsoSvc', 'TrustedInstaller') {
        $s = Get-Service -Name $n -ErrorAction SilentlyContinue
        if ($s) { $st = ''; try { $st = [string](Get-CimInstance Win32_Service -Filter "Name='$n'" -ErrorAction Stop).StartMode } catch { }
                  $o.Services += [pscustomobject]@{ Name = $n; Display = $s.DisplayName; Status = [string]$s.Status; StartMode = $st } }
    }
    $o.RebootPending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
    try { $r = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results; $o.LastSearch = $r.LastSearchSuccessDate; $o.LastInstall = $r.LastInstallationSuccessDate } catch { }
    try { $o.Busy = [bool](New-Object -ComObject Microsoft.Update.Installer).IsBusy } catch { }
    try { $o.CacheGB = [math]::Round(((Get-ChildItem "$env:SystemRoot\SoftwareDistribution\Download" -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum) / 1GB, 1) } catch { }
    try { $d = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'" -ErrorAction Stop; $o.FreeGB = [math]::Round($d.FreeSpace / 1GB, 1); $o.FreePercent = [math]::Round(100 * $d.FreeSpace / $d.Size) } catch { }
    foreach ($k in @(@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'WUServer', 'DoNotConnectToWindowsUpdateInternetLocations', 'DisableWindowsUpdateAccess', 'SetDisableUXWUAccess', 'TargetReleaseVersion'),
                     @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU', 'UseWUServer', 'NoAutoUpdate'))) {
        foreach ($v in $k[1..($k.Count - 1)]) { try { $x = (Get-ItemProperty -LiteralPath $k[0] -Name $v -ErrorAction Stop).$v; $o.Policies[$v] = [string]$x } catch { } }
    }
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Id = 20; StartTime = (Get-Date).AddDays(-30) } -MaxEvents 50 -ErrorAction Stop)
        $o.Failures = $ev.Count; if ($ev.Count) { $m = ([string]$ev[0].Message -replace '\s+', ' '); $o.LastFailure = "$($ev[0].TimeCreated.ToString('dd.MM.yyyy HH:mm')): $($m.Substring(0, [math]::Min(220, $m.Length)))" }
    } catch { }
    $o.Winget = [bool](Get-ChildItem "$env:ProgramFiles\WindowsApps\Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe\winget.exe" -ErrorAction SilentlyContinue | Select-Object -First 1)
    [pscustomobject]$o
}
function Get-DUWuHealthFindings {
    <# Bewertet den Zustand von Windows Update (testbar). Fix = Reparaturschritt für Repair-DUWindowsUpdate. #>
    param([object]$Data, [datetime]$Now = (Get-Date))
    $R = { param($id, $check, $amp, $val, $rec, $fix, $doc) [pscustomobject]@{ Id = $id; Pruefung = $check; Ampel = $amp; Wert = [string]$val; Empfehlung = [string]$rec; Fix = [string]$fix; Doku = [string]$doc } }
    $d = $Data
    $bad = @($d.Services | Where-Object { $_.StartMode -eq 'Disabled' -or ($_.Name -in 'cryptsvc' -and $_.Status -ne 'Running') })
    & $R 'W01' 'Update-Dienste' $(if ($bad) { 'Rot' } else { 'Grün' }) $(if ($bad) { (@($bad | ForEach-Object { "$($_.Display): $($_.Status), $($_.StartMode)" }) -join '; ') } else { (@($d.Services | ForEach-Object { "$($_.Name) $($_.StartMode)" }) -join ', ') }) $(if ($bad) { 'Dienste deaktiviert oder angehalten: auf Standard zurücksetzen.' } else { 'In Ordnung.' }) $(if ($bad) { 'Services' } else { '' }) $script:DUWuDocs.Troubleshoot
    $ls = $null; try { if ($d.LastSearch -and ([datetime]$d.LastSearch).Year -gt 2000) { $ls = [datetime]$d.LastSearch } } catch { }
    $li = $null; try { if ($d.LastInstall -and ([datetime]$d.LastInstall).Year -gt 2000) { $li = [datetime]$d.LastInstall } } catch { }
    $sd = if ($ls) { [int]($Now - $ls).TotalDays } else { 9999 }
    & $R 'W02' 'Letzte erfolgreiche Suche' $(if ($sd -gt 7) { 'Gelb' } else { 'Grün' }) $(if ($ls) { "$($ls.ToString('dd.MM.yyyy HH:mm')) (vor $sd Tagen)" } else { 'unbekannt' }) $(if ($sd -gt 7) { 'Windows Update sucht nicht mehr: Dienste prüfen und Update-Cache leeren.' } else { 'In Ordnung.' }) $(if ($sd -gt 7) { 'ClearCache' } else { '' }) $script:DUWuDocs.Troubleshoot
    $id = if ($li) { [int]($Now - $li).TotalDays } else { 9999 }
    & $R 'W03' 'Letzte erfolgreiche Installation' $(if ($id -gt 45) { 'Gelb' } else { 'Grün' }) $(if ($li) { "$($li.ToString('dd.MM.yyyy HH:mm')) (vor $id Tagen)" } else { 'unbekannt' }) $(if ($id -gt 45) { 'Seit über 45 Tagen keine Installation: Updates suchen; scheitern sie, Reparatur (Cache, DISM, SFC) ausführen.' } else { 'In Ordnung.' }) '' $script:DUWuDocs.Troubleshoot
    $f = [int]$d.Failures
    $cs = [string]$d.LastFailure -match '0x800F081F|0x800F0831|0x80073712|0x800F0922|0x800736B3|0x80070570'
    if ($cs) {
        & $R 'W04' 'Fehlgeschlagene Installationen (30 Tage)' 'Rot' "$f, zuletzt $($d.LastFailure)" 'Komponentenspeicher beschädigt oder Quelldateien fehlen: DISM /RestoreHealth und SFC ausführen (dauert bis zu 45 Minuten), neu starten, erneut installieren. Hilft das nicht: Einstellungen > System > Wiederherstellung > "Probleme mit Windows Update beheben" > "Jetzt neu installieren" (installiert die aktuelle Windows-Version neu, Programme und Dateien bleiben).' 'Dism' $script:DUWuDocs.Reinstall
    } else {
        & $R 'W04' 'Fehlgeschlagene Installationen (30 Tage)' $(if ($f -ge 3) { 'Rot' } elseif ($f) { 'Gelb' } else { 'Grün' }) $(if ($f) { "$f, zuletzt $($d.LastFailure)" } else { 'keine' }) $(if ($f) { 'Wiederholte Fehler: zuerst Update-Cache leeren, bei Fortbestehen DISM und SFC. Fehlercode (0x…) im Text bei Microsoft nachschlagen.' } else { 'In Ordnung.' }) $(if ($f -ge 3) { 'Dism' } elseif ($f) { 'ClearCache' } else { '' }) $script:DUWuDocs.Errors
    }
    & $R 'W05' 'Neustart ausstehend' $(if ($d.RebootPending) { 'Gelb' } else { 'Grün' }) $(if ($d.RebootPending) { 'ja' } else { 'nein' }) $(if ($d.RebootPending) { 'Erst neu starten - viele Update-Fehler verschwinden danach. Reparaturen erst nach dem Neustart.' } else { 'In Ordnung.' }) '' $script:DUWuDocs.Troubleshoot
    if ($null -ne $d.FreeGB) { $low = ([double]$d.FreeGB -lt 15)
        & $R 'W06' 'Freier Speicher Systemlaufwerk' $(if ($d.FreeGB -lt 8) { 'Rot' } elseif ($low) { 'Gelb' } else { 'Grün' }) "$($d.FreeGB) GB frei ($($d.FreePercent) %)" $(if ($low) { 'Für Funktionsupdates werden ca. 20 GB benötigt: Speicher freigeben (Speicheroptimierung, Temp leeren in der Geräteprüfung).' } else { 'In Ordnung.' }) '' $script:DUWuDocs.Space }
    if ($null -ne $d.CacheGB) { & $R 'W07' 'Update-Cache (SoftwareDistribution\Download)' $(if ($d.CacheGB -gt 10) { 'Gelb' } else { 'Grün' }) "$($d.CacheGB) GB" $(if ($d.CacheGB -gt 10) { 'Ungewöhnlich groß: Update-Cache leeren.' } else { 'In Ordnung.' }) $(if ($d.CacheGB -gt 10) { 'ClearCache' } else { '' }) $script:DUWuDocs.Reset }
    $pol = $d.Policies; $pk = @(); if ($pol) { $pk = @($pol.PSObject.Properties | ForEach-Object { $_.Name }); if ($pol -is [System.Collections.IDictionary]) { $pk = @($pol.Keys) } }
    $get = { param($n) if ($pol -is [System.Collections.IDictionary]) { $pol[$n] } else { $pol.$n } }
    $blk = @(); if ((& $get 'WUServer') -and [string](& $get 'UseWUServer') -eq '1') { $blk += "WSUS-Server $(& $get 'WUServer')" }
    foreach ($n in 'DoNotConnectToWindowsUpdateInternetLocations', 'DisableWindowsUpdateAccess', 'SetDisableUXWUAccess', 'NoAutoUpdate') { if ([string](& $get $n) -eq '1') { $blk += "$n = 1" } }
    & $R 'W08' 'Update-Richtlinien' $(if ($blk) { 'Rot' } else { 'Grün' }) $(if ($blk) { $blk -join '; ' } elseif ($pk.Count) { "gesetzt: $($pk -join ', ')" } else { 'keine' }) $(if ($blk) { 'Richtlinien leiten Updates auf einen WSUS-Server um oder sperren Windows Update (oft Reste einer früheren Domäne oder von "Tuning"-Programmen): entfernen.' } else { 'In Ordnung.' }) $(if ($blk) { 'WsusPolicy' } else { '' }) $script:DUWuDocs.Policies
    & $R 'W09' 'winget (App-Installer)' $(if ($d.Winget) { 'Grün' } else { 'Gelb' }) $(if ($d.Winget) { 'vorhanden' } else { 'nicht gefunden' }) $(if ($d.Winget) { 'In Ordnung. Bei Fehlern "Quelle" im Protokoll: winget-Quellen zurücksetzen.' } else { 'App-Installer aus dem Microsoft Store installieren bzw. aktualisieren (Drittanbieter-Updates brauchen winget).' }) $(if ($d.Winget) { 'WingetReset' } else { '' }) $script:DUWuDocs.Winget
    if ($d.Busy) { & $R 'W10' 'Installation läuft gerade' 'Info' 'ja' 'Mit Reparaturen warten, bis die laufende Installation fertig ist.' '' '' }
}
function Get-DUWindowsUpdateHealth {
    <#
    .SYNOPSIS  Prüft Windows Update auf diesem Computer (Dienste, letzte Suche/Installation, Fehler der letzten 30 Tage, ausstehender Neustart,
               freier Speicher, Update-Cache, sperrende Richtlinien, winget) und schlägt passende Reparaturschritte vor.
    .EXAMPLE   Get-DUWindowsUpdateHealth | Format-Table Ampel, Pruefung, Wert, Fix -AutoSize
    #>
    [CmdletBinding()] param([object]$Data)
    if (-not $Data) { $Data = & $script:DUWuHealthBlock }
    Get-DUWuHealthFindings -Data $Data
}
function Get-DUProgressPercent([byte[]]$Bytes) {
    # letzter Prozentwert aus der Ausgabe von DISM (ANSI) oder SFC (UTF-16) (testbar)
    if (-not $Bytes -or -not $Bytes.Length) { return $null }
    $t = ([System.Text.Encoding]::Default.GetString($Bytes)) -replace "`0", ''
    $m = [regex]::Matches($t, '(\d{1,3}(?:[.,]\d)?)\s?%')
    if (-not $m.Count) { return $null }
    $v = 0.0; if ([double]::TryParse(($m[$m.Count - 1].Groups[1].Value -replace ',', '.'), [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$v) -and $v -le 100) { $v } else { $null }
}
function Invoke-DUNativeWithProgress {
    # Langes Programm (DISM, SFC) ohne Fenster starten und alle 30 s Fortschritt + Laufzeit ins Protokoll schreiben,
    # damit Oberfläche und Log zeigen, dass etwas passiert. Rückgabe: Exitcode.
    param([string]$Exe, [string[]]$Arguments, [string]$Label, [int]$ExpectMinutes = 30)
    $tmp = Join-Path $env:TEMP ("DU-{0}-{1}.txt" -f $Label, [guid]::NewGuid().ToString('N').Substring(0, 8))
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = Join-Path $env:SystemRoot 'System32\cmd.exe'
    $psi.Arguments = '/c ""{0}" {1} > "{2}" 2>&1"' -f $Exe, ($Arguments -join ' '), $tmp
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $t0 = Get-Date; $last = $null; $lastLog = Get-Date
    Write-DULog "${Label} gestartet - dauert meist 5-$ExpectMinutes Minuten und steht zwischendurch lange bei einem Wert. Bitte nicht abbrechen, der Fortschritt wird alle 30 Sekunden gemeldet."
    while (-not $p.WaitForExit(30000)) {
        $pc = $null; try { $pc = Get-DUProgressPercent ([System.IO.File]::ReadAllBytes($tmp)) } catch { }
        $min = [math]::Floor(((Get-Date) - $t0).TotalMinutes)
        if ($pc -ne $last -or ((Get-Date) - $lastLog).TotalMinutes -ge 2) {
            Write-DULog ("{0}: {1} - läuft seit {2} min{3}" -f $Label, $(if ($null -ne $pc) { "$pc %" } else { 'arbeitet' }), $min, $(if ($min -ge $ExpectMinutes) { ' (dauert länger als üblich, ist aber normal bei beschädigtem Speicher)' }))
            $last = $pc; $lastLog = Get-Date
        }
    }
    $code = $p.ExitCode
    try { $tail = @(([System.Text.Encoding]::Default.GetString([System.IO.File]::ReadAllBytes($tmp)) -replace "`0", '') -split "`r?`n|`r" | Where-Object { $_.Trim() -and $_ -notmatch '^\s*\[?=*\s*\d' } | Select-Object -Last 3); if ($tail) { Write-DULog "${Label}: $($tail -join ' | ')" } } catch { }
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    Write-DULog ("{0} beendet nach {1:0} min, Code {2}" -f $Label, ((Get-Date) - $t0).TotalMinutes, $code) $(if ($code -eq 0) { 'OK' } else { 'WARN' })
    $code
}
function Repair-DUWindowsUpdate {
    <#
    .SYNOPSIS  Repariert Windows Update auf diesem Computer. Schritte: Services, ClearCache, Dism, Sfc, WingetReset, WsusPolicy.
               Ohne -Step: die Schritte, die Get-DUWindowsUpdateHealth vorschlägt (mindestens Dienste + Cache). -Full = alle außer WsusPolicy.
               Vorschau mit -WhatIf. Startet NIE selbst neu.
    .EXAMPLE   Repair-DUWindowsUpdate -WhatIf
    .EXAMPLE   Repair-DUWindowsUpdate -Step ClearCache, Dism, Sfc
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([ValidateSet('Services', 'ClearCache', 'Dism', 'Sfc', 'WingetReset', 'WsusPolicy')][string[]]$Step, [switch]$Full, [switch]$Force, [string]$ConfigPath, [hashtable]$Config)
    if ($Full) { $Step = @('Services', 'ClearCache', 'Dism', 'Sfc', 'WingetReset') }
    if (-not $Step) {
        $Step = @(@('Services', 'ClearCache') + @(Get-DUWindowsUpdateHealth | Where-Object { $_.Fix -and $_.Ampel -in 'Rot', 'Gelb' } | ForEach-Object Fix))
    }
    if ($Step -contains 'Dism' -and $Step -notcontains 'Sfc') { $Step = @($Step) + 'Sfc' }   # Microsoft: erst DISM, dann SFC
    $order = @($script:DUWuSteps.Keys)
    $Step = @($order | Where-Object { $Step -contains $_ })
    $plan = @($Step | ForEach-Object { "$_ : $($script:DUWuSteps[$_])" })
    if (-not $PSCmdlet.ShouldProcess((($plan -join "`n") + "`n"), 'Windows Update reparieren', 'Reparatur')) { return [pscustomobject]@{ Steps = $Step; Done = @(); Errors = @(); Plan = $plan; Backup = $null } }
    $done = New-Object System.Collections.Generic.List[string]; $errs = New-Object System.Collections.Generic.List[string]; $bk = $null
    $run = { param($exe, [string[]]$a) $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'; try { $null = & $exe @a 2>$null; $LASTEXITCODE } finally { $ErrorActionPreference = $old } }
    foreach ($s in $Step) {
        Write-DULog "Reparatur Windows Update: $s …"
        try {
            switch ($s) {
                'Services' {
                    $want = @{ wuauserv = 'Manual'; bits = 'Manual'; cryptsvc = 'Automatic'; UsoSvc = 'Automatic'; TrustedInstaller = 'Manual' }
                    foreach ($n in $want.Keys) {
                        $sv = Get-Service -Name $n -ErrorAction SilentlyContinue; if (-not $sv) { continue }
                        $mode = ''; try { $mode = [string](Get-CimInstance Win32_Service -Filter "Name='$n'").StartMode } catch { }
                        if ($mode -eq 'Disabled') { Set-Service -Name $n -StartupType $want[$n] -ErrorAction Stop; $done.Add("${n}: Starttyp $($want[$n])") }
                    }
                    foreach ($n in 'cryptsvc', 'bits', 'wuauserv') { try { Start-Service -Name $n -ErrorAction Stop } catch { } }
                    $done.Add('Update-Dienste geprüft und gestartet')
                }
                'ClearCache' { $done.Add("Update-Cache: $(& $script:ResetCacheBlock ([bool]$Force))") }
                'Dism' { $c = Invoke-DUNativeWithProgress -Exe (Join-Path $env:SystemRoot 'System32\dism.exe') -Arguments @('/Online', '/Cleanup-Image', '/RestoreHealth', '/NoRestart') -Label 'DISM' -ExpectMinutes 45; if ($c -eq 0) { $done.Add('DISM RestoreHealth: erfolgreich') } else { $errs.Add("DISM RestoreHealth: Code $c (Protokoll %windir%\Logs\DISM\dism.log)") } }
                'Sfc' { $c = Invoke-DUNativeWithProgress -Exe (Join-Path $env:SystemRoot 'System32\sfc.exe') -Arguments @('/scannow') -Label 'SFC' -ExpectMinutes 20; if ($c -eq 0) { $done.Add('SFC: keine Integritätsverletzungen oder repariert') } else { $errs.Add("SFC: Code $c (Details %windir%\Logs\CBS\CBS.log; ggf. nach Neustart wiederholen)") } }
                'WingetReset' { $r = @(Repair-DUClient -ComputerName $env:COMPUTERNAME -Fix WingetReset -NoRecheck -Confirm:$false)[0]
                    if ($r -and @($r.Errors).Count) { $errs.Add("winget: $(@($r.Errors) -join '; ')") } else { $done.Add('winget-Quellen zurückgesetzt') } }
                'WsusPolicy' {
                    $keys = @(@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'WUServer', 'WUStatusServer', 'UpdateServiceUrlAlternate', 'DoNotConnectToWindowsUpdateInternetLocations', 'DisableWindowsUpdateAccess', 'SetDisableUXWUAccess'),
                              @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU', 'UseWUServer', 'NoAutoUpdate'))
                    $before = @(foreach ($k in $keys) { foreach ($v in $k[1..($k.Count - 1)]) { try { $x = Get-ItemProperty -LiteralPath $k[0] -Name $v -ErrorAction Stop
                        $t = (Get-Item -LiteralPath $k[0]).GetValueKind($v).ToString()
                        [pscustomobject]@{ Key = ($k[0] -replace '^HKLM:\\', 'HKLM\'); ValueName = $v; Type = $t; Existed = $true; Data = $x.$v } } catch { } } })
                    if ($before) {
                        $cfg = Get-DUConfigOrDefault $Config $ConfigPath
                        $bk = Save-DUAdSnapshot -Name 'Lokal_WU_Richtlinien' -Object $before -Config $cfg
                        foreach ($b in $before) { Remove-ItemProperty -LiteralPath (ConvertTo-DUPsRegPath $b.Key) -Name $b.ValueName -ErrorAction SilentlyContinue }
                        $done.Add("Richtlinienwerte entfernt: $(@($before | ForEach-Object ValueName) -join ', ') (Sicherung $bk, rückgängig mit Restore-DULocalBaseline -Path)")
                        try { Restart-Service wuauserv -Force -ErrorAction Stop } catch { }
                    } else { $done.Add('keine sperrenden Richtlinienwerte gefunden') }
                }
            }
        } catch { $errs.Add("$s : $($_.Exception.Message)") }
    }
    foreach ($x in $done) { Write-DULog "Reparatur: $x" 'OK' }; foreach ($x in $errs) { Write-DULog "Reparatur: $x" 'ERROR' }
    [pscustomobject]@{ Steps = $Step; Done = @($done); Errors = @($errs); Plan = $plan; Backup = $bk; Hint = 'Danach neu starten und erneut nach Updates suchen.' }
}

# ------------------------------ Zeitgesteuertes automatisches Update (lokal) ------------------------------
$script:DULocalScheduleTask = 'DomainUpdate-Automatik'
$script:DULocalSchedulePath = '\DomainUpdate\'
function Get-DULocalScheduleArgument {
    # Argumente für Start-DomainUpdate.ps1 (testbar)
    param([string]$Script, [ValidateSet('Install', 'Scan')][string]$Mode = 'Install', [switch]$IncludeDrivers, [ValidateSet('None', 'IfRequired', 'Force')][string]$RebootMode = 'None', [string]$RebootAt, [switch]$SkipWinget)
    $a = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Script`" -Local"
    if ($Mode -eq 'Scan') { $a += ' -ScanOnly' }
    if ($IncludeDrivers) { $a += ' -IncludeDrivers' }
    if ($SkipWinget) { $a += ' -SkipWinget' }
    $a += " -RebootMode $RebootMode"
    if ($RebootAt -and $RebootMode -ne 'None') { $a += " -RebootAt `"$RebootAt`"" }
    $a
}
function Register-DULocalUpdateSchedule {
    <#
    .SYNOPSIS  Zeitgesteuertes automatisches Update für DIESEN Computer: geplante Aufgabe (SYSTEM) startet Start-DomainUpdate.ps1 -Local
               an den gewählten Tagen. Optional mit Treibern aus Windows Update. Verpasste Termine werden nachgeholt, sobald der PC läuft.
               Neustart standardmäßig AUS (nur melden).
    .PARAMETER Days        Wochentage, z. B. Wednesday oder Monday,Thursday. 'Daily' = täglich.
    .PARAMETER Time        Uhrzeit HH:mm.
    .PARAMETER Mode        Install (Standard) oder Scan (nur prüfen und berichten).
    .EXAMPLE   Register-DULocalUpdateSchedule -Days Wednesday -Time 12:00 -IncludeDrivers
    .EXAMPLE   Register-DULocalUpdateSchedule -Days Daily -Time 19:00 -RebootMode IfRequired -RebootAt 22:00
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([string[]]$Days = @('Wednesday'), [string]$Time = '12:00', [ValidateSet('Install', 'Scan')][string]$Mode = 'Install', [switch]$IncludeDrivers, [switch]$SkipWinget,
          [ValidateSet('None', 'IfRequired', 'Force')][string]$RebootMode = 'None', [string]$RebootAt, [switch]$WakeToRun)
    if ($Time -notmatch '^([01]?\d|2[0-3]):[0-5]\d$') { throw "Uhrzeit '$Time' ungültig (HH:mm)." }
    $Days = @($Days | ForEach-Object { $_ -split '\s*,\s*' } | Where-Object { $_ })
    $valid = 'Daily', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'
    foreach ($d in $Days) { if ($valid -notcontains $d) { throw "Tag '$d' ungültig ($($valid -join ', '))." } }
    $root = Split-Path $script:ModuleRoot -Parent
    $scr = Join-Path $root 'Start-DomainUpdate.ps1'
    if (-not (Test-Path -LiteralPath $scr)) { throw "Start-DomainUpdate.ps1 nicht gefunden: $scr" }
    $sa = @{ Script = $scr; Mode = $Mode; RebootMode = $RebootMode; IncludeDrivers = $IncludeDrivers; SkipWinget = $SkipWinget }; if ($RebootAt) { $sa.RebootAt = $RebootAt }
    $arg = Get-DULocalScheduleArgument @sa
    $when = if ($Days -contains 'Daily') { 'täglich' } else { ($Days -join ', ') }
    $desc = "$script:DUProductName: automatisches Update ($(if ($Mode -eq 'Scan') { 'nur prüfen' } else { 'installieren' })$(if ($IncludeDrivers) { ', mit Treibern' }), $when $Time, Neustart $RebootMode)"
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Geplante Aufgabe $script:DULocalScheduleTask einrichten: $when $Time")) { return }
    $at = [datetime]::ParseExact($Time, 'H:mm', [Globalization.CultureInfo]::InvariantCulture)
    $trg = if ($Days -contains 'Daily') { New-ScheduledTaskTrigger -Daily -At $at } else { New-ScheduledTaskTrigger -Weekly -DaysOfWeek $Days -At $at }
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg -WorkingDirectory $root
    $pri = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $set = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 4) -MultipleInstances IgnoreNew -WakeToRun:$WakeToRun
    Register-ScheduledTask -TaskName $script:DULocalScheduleTask -TaskPath $script:DULocalSchedulePath -Action $act -Trigger $trg -Principal $pri -Settings $set -Description $desc -Force | Out-Null
    Write-DULog "Automatisches Update eingerichtet: $desc" 'OK'
    Get-DULocalUpdateSchedule
}
function Get-DULocalUpdateSchedule {
    <# .SYNOPSIS  Zeigt das zeitgesteuerte automatische Update dieses Computers (Zeitplan, letzter/nächster Lauf, Ergebnis). #>
    [CmdletBinding()] param()
    $t = Get-ScheduledTask -TaskName $script:DULocalScheduleTask -TaskPath $script:DULocalSchedulePath -ErrorAction SilentlyContinue
    if (-not $t) { return [pscustomobject]@{ Eingerichtet = $false; Beschreibung = 'kein automatisches Update eingerichtet'; LetzterLauf = ''; Ergebnis = ''; NaechsterLauf = ''; Treiber = $false; Status = '' } }
    $i = $null; try { $i = Get-ScheduledTaskInfo -TaskName $script:DULocalScheduleTask -TaskPath $script:DULocalSchedulePath -ErrorAction Stop } catch { }
    $a = [string]@($t.Actions)[0].Arguments
    [pscustomobject]@{ Eingerichtet = $true; Beschreibung = [string]$t.Description; Status = [string]$t.State
        LetzterLauf = $(if ($i -and $i.LastRunTime -and $i.LastRunTime.Year -gt 2000) { $i.LastRunTime.ToString('dd.MM.yyyy HH:mm') } else { 'noch nie' })
        Ergebnis = $(if ($i -and $i.LastRunTime -and $i.LastRunTime.Year -gt 2000) { '0x{0:X8}' -f [int]$i.LastTaskResult } else { '' })
        NaechsterLauf = $(if ($i -and $i.NextRunTime) { $i.NextRunTime.ToString('dd.MM.yyyy HH:mm') } else { '' })
        Treiber = ($a -match '-IncludeDrivers'); NurPruefen = ($a -match '-ScanOnly') }
}
function Unregister-DULocalUpdateSchedule {
    <# .SYNOPSIS  Entfernt das zeitgesteuerte automatische Update dieses Computers. #>
    [CmdletBinding(SupportsShouldProcess)] param()
    $t = Get-ScheduledTask -TaskName $script:DULocalScheduleTask -TaskPath $script:DULocalSchedulePath -ErrorAction SilentlyContinue
    if (-not $t) { Write-DULog 'Kein automatisches Update eingerichtet.'; return }
    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Geplante Aufgabe $script:DULocalScheduleTask entfernen")) { Unregister-ScheduledTask -TaskName $script:DULocalScheduleTask -TaskPath $script:DULocalSchedulePath -Confirm:$false; Write-DULog 'Automatisches Update entfernt.' 'OK' }
}
function Start-DULocalUpdateSchedule {
    <# .SYNOPSIS  Startet das automatische Update sofort (Test). #>
    [CmdletBinding()] param()
    Start-ScheduledTask -TaskName $script:DULocalScheduleTask -TaskPath $script:DULocalSchedulePath -ErrorAction Stop
    Write-DULog 'Automatisches Update gestartet (läuft im Hintergrund als SYSTEM, Bericht danach im Report-Ordner).' 'OK'
}
