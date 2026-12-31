# =============================================================================
# DomainUpdate v4.4 - Geräte-Hygiene für Arbeitsstationen und Server
# Prüfung per WinRM mit Ampel (Rot/Gelb/Grün/Info), jede Empfehlung mit Herstellerlink (Microsoft),
# optionale Korrekturen (Vorschau, Rückfrage, Sicherung), lokales Admin-Konto WS_Admin über Windows LAPS.
# Bewusst einfache Sprachmittel (Windows PowerShell 5.1).
# =============================================================================

# Anleitungen beim Hersteller je Prüfpunkt - URLs per Websuche geprüft 13.12.2026
$script:DUDevDocs = @{
    G00 = 'https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management'
    I00 = 'https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information'
    I02 = 'https://support.Microsoft.com/kb/2028504'
    I03 = 'https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts'
    G01 = 'https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information'
    G02 = 'https://learn.microsoft.com/en-us/windows/deployment/update/waas-restart'
    G03 = 'https://learn.microsoft.com/windows/configuration/storage/storage-sense'
    G04 = 'https://learn.microsoft.com/windows/configuration/storage/storage-sense'
    G05 = 'https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-windows'
    G06 = 'https://learn.microsoft.com/windows/security/operating-system-security/network-security/windows-firewall'
    G07 = 'https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/faq'
    G08 = 'https://learn.microsoft.com/windows-hardware/design/device-experiences/oem-secure-boot'
    G09 = 'https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3'
    G10 = 'https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts'
    G11 = 'https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview'
    G12 = 'https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts'
    G13 = 'https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts'
    G14 = 'https://technet.microsoft.com/library/2871997'
    G15 = 'https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection'
    G16 = 'https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/'
    G17 = 'https://support.microsoft.com/help/5065506'
    G18 = 'https://techcommunity.microsoft.com/blog/networkingblog/aligning-on-mdns-ramping-down-netbios-name-resolution-and-llmnr/3290816'
    G19 = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc732713(v=ws.10)'
    G20 = 'https://learn.microsoft.com/en-us/windows/deployment/update/waas-restart'
    G21 = 'https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/How-the-Windows-Time-Service-Works'
    G22 = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-service-accounts'
    E01 = 'https://support.Microsoft.com/kb/2028504'
    E02 = 'https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-stop-errors-guidance'
    E03 = 'https://learn.microsoft.com/en-us/troubleshoot/windows-server/backup-and-storage/troubleshoot-data-corruption-and-disk-errors'
    E04 = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625'
    E05 = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102'
    E06 = 'https://learn.microsoft.com/pt-br/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4697'
    E07 = 'https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus'
    E08 = 'https://learn.microsoft.com/windows/win32/wes/windows-event-log'
    I01 = 'https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-logon'
    LAPS = 'https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-scenarios-windows-server-active-directory'
    LAPSPOL = 'https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-management-policy-settings'
}

# Korrekturen: Hart = Härtung (optional, kann Altgeräte/Programme stören); Reboot = wirkt erst nach Neustart (Neustart macht das Tool NIE selbst)
$script:DUDevFixes = [ordered]@{
    ClearTemp   = @{ Hart = $false; Reboot = $false; Text = 'Temporäre Dateien älter als {1} Tage werden gelöscht (C:\Windows\Temp und Temp-Ordner aller Benutzerprofile). Gesperrte Dateien bleiben liegen. Temp-Dateien werden nicht gesichert (Wegwerfdateien).' }
    SigUpdate   = @{ Hart = $false; Reboot = $false; Text = 'Microsoft Defender lädt sofort die neuesten Signaturen (Update-MpSignature).' }
    FirewallOn  = @{ Hart = $false; Reboot = $false; Text = 'Die Windows-Firewall wird für alle Profile (Domäne, Privat, Öffentlich) eingeschaltet. Vorheriger Zustand wird gesichert. Freigaberegeln bleiben unverändert.' }
    Smb1Off     = @{ Hart = $false; Reboot = $true;  Text = 'SMBv1 wird abgeschaltet (Server-Seite und Windows-Feature). Sehr alte Geräte (z. B. Scanner mit SMB1) können danach nicht mehr auf Freigaben schreiben. Vollständig nach Neustart.' }
    GuestOff    = @{ Hart = $false; Reboot = $false; Text = 'Das lokale Gastkonto wird deaktiviert.' }
    WDigestOff  = @{ Hart = $false; Reboot = $false; Text = 'WDigest speichert keine Klartext-Kennwörter mehr im Speicher (UseLogonCredential = 0). Wirkt ab der nächsten Anmeldung.' }
    RdpNla      = @{ Hart = $false; Reboot = $false; Text = 'Remotedesktop verlangt Netzwerkebenen-Authentifizierung (NLA). Sehr alte RDP-Programme ohne NLA können sich nicht mehr verbinden.' }
    TimeDomHier = @{ Hart = $false; Reboot = $false; Text = 'Das Gerät holt die Zeit wieder über die Domäne (NT5DS); Dienst w32time wird neu gestartet. Vorherige Werte werden gesichert.' }
    PsV2Off     = @{ Hart = $true;  Reboot = $false; Text = 'Windows PowerShell 2.0 wird deaktiviert (Downgrade-Angriffe). Nur sehr alte Skripte, die ausdrücklich Version 2 verlangen, laufen danach nicht mehr.' }
    LsaPpl      = @{ Hart = $true;  Reboot = $true;  Text = 'LSA-Schutz wird eingeschaltet (RunAsPPL = 1): Kennwortdiebstahl aus dem Speicher wird erschwert. Selten verweigern alte Treiber/Plugins (z. B. Smartcard-, VPN-Module) danach den Dienst. Wirkt nach Neustart.' }
    LlmnrOff    = @{ Hart = $true;  Reboot = $false; Text = 'LLMNR (Namensauflösung per Multicast) wird lokal per Richtlinienwert abgeschaltet (EnableMulticast = 0). Besser domänenweit per GPO; in einer Domäne mit DNS wird LLMNR nicht gebraucht.' }
}

function Get-DUDeviceHealthSettings([hashtable]$Config) {
    $d = @{ Days = 14; TempDays = 7; TempWarnMB = 1024; UptimeDays = 30; FreePercent = 10; FailedLogonWarn = 20; SigAgeDays = 3; HotfixDays = 45
            AdminName = 'WS_Admin'; AllowedAdmins = @(); Exclude = @() }
    if ($Config -and $Config.DeviceHealth) { foreach ($k in @($Config.DeviceHealth.Keys)) { if ($null -ne $Config.DeviceHealth[$k] -and "$($Config.DeviceHealth[$k])" -ne '') { $d[$k] = $Config.DeviceHealth[$k] } } }
    $d
}

# ------------------------------ Datensammlung (läuft auf dem Gerät) ------------------------------
$script:DeviceHealthBlock = {
    param([int]$Days, [int]$TempDays, [string]$Threat)
    $ErrorActionPreference = 'SilentlyContinue'
    $r = [ordered]@{ Name = $env:COMPUTERNAME; Errors = @() }
    $rv = { param($p, $n) try { (Get-ItemProperty -Path $p -Name $n -ErrorAction Stop).$n } catch { $null } }
    #<AV-ERKENNUNG>#
    $since = (Get-Date).AddDays(-$Days)
    $ev = { param($log, $ids, $max) if (-not $max) { $max = 500 }
        try { @(Get-WinEvent -FilterHashtable @{ LogName = $log; Id = $ids; StartTime = $since } -MaxEvents $max -ErrorAction Stop) } catch { @() } }
    $prop = { param($e, $i) try { [string]$e.Properties[$i].Value } catch { '' } }
    $first = { param($t, $n) $s = (([string]$t) -replace '\s+', ' ').Trim(); if ($s.Length -gt $n) { $s.Substring(0, $n) + ' …' } else { $s } }

    # System
    $os = Get-CimInstance Win32_OperatingSystem; $cs = Get-CimInstance Win32_ComputerSystem
    $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $r.OS = [string]$os.Caption; $r.Build = "$($os.Version).$(& $rv $cv 'UBR')"; $r.DisplayVersion = [string](& $rv $cv 'DisplayVersion')
    $r.ProductType = [int]$os.ProductType
    $r.LastBoot = $os.LastBootUpTime; $r.UptimeDays = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalDays, 1)
    $r.Model = "$($cs.Manufacturer) $($cs.Model)".Trim(); $r.RamGB = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
    $sd = $env:SystemDrive
    $ld = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$sd'"
    $r.SysSizeGB = [math]::Round($ld.Size / 1GB, 1); $r.SysFreeGB = [math]::Round($ld.FreeSpace / 1GB, 1)
    $r.SysFreePct = 0; if ($ld.Size) { $r.SysFreePct = [math]::Round(100 * $ld.FreeSpace / $ld.Size, 1) }
    $pr = $false
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pr = $true }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pr = $true }
    $r.PendingReboot = $pr
    $hf = @(Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending)
    $r.LastHotfix = $null; if ($hf) { $r.LastHotfix = $hf[0].InstalledOn; $r.LastHotfixId = [string]$hf[0].HotFixID }

    # Temp-Ordner
    $cut = (Get-Date).AddDays(-$TempDays); $tot = 0.0; $old = 0.0; $dirs = 0
    $tmp = New-Object System.Collections.Generic.List[string]
    $tmp.Add((Join-Path $env:SystemRoot 'Temp'))
    foreach ($u in @(Get-ChildItem -Path (Join-Path $sd 'Users') -Directory -Force)) { $p = Join-Path $u.FullName 'AppData\Local\Temp'; if (Test-Path -LiteralPath $p) { $tmp.Add($p) } }
    foreach ($p in $tmp) { $dirs++
        foreach ($f in @(Get-ChildItem -LiteralPath $p -Recurse -File -Force)) { $tot += $f.Length; if ($f.LastWriteTime -lt $cut) { $old += $f.Length } } }
    $r.TempMB = [math]::Round($tot / 1MB); $r.TempOldMB = [math]::Round($old / 1MB); $r.TempDirs = $dirs

    # Virenschutz
    $r.Defender = $null; $mp = $null
    try { $mp = Get-MpComputerStatus -ErrorAction Stop
          $r.Defender = [ordered]@{ AV = [bool]$mp.AntivirusEnabled; RT = [bool]$mp.RealTimeProtectionEnabled; SigAge = [int]$mp.AntivirusSignatureAge; Tamper = [bool]$mp.IsTamperProtected; Mode = [string]$mp.AMRunningMode; SigVersion = [string]$mp.AntivirusSignatureVersion } } catch { }
    $r.AvProducts = @(& $avScan $mp)

    # Firewall, BitLocker, Secure Boot, TPM, VBS
    $r.FirewallOff = @(Get-NetFirewallProfile | Where-Object { -not $_.Enabled } | ForEach-Object { [string]$_.Name })
    $r.FirewallProfiles = @(Get-NetFirewallProfile | ForEach-Object { [string]$_.Name }).Count
    $r.BitLocker = 'nicht verfügbar'
    $bv = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$sd'"
    if ($bv) { $ps = [int]$bv.ProtectionStatus; if ($ps -eq 1) { $r.BitLocker = 'an' } elseif ($ps -eq 0) { $r.BitLocker = 'aus' } else { $r.BitLocker = 'unbekannt' } }
    $r.SecureBoot = $null; try { $r.SecureBoot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { }
    $r.Tpm = 'keins'; $t = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftTpm' -ClassName Win32_Tpm
    if ($t) { $r.Tpm = ([string]$t.SpecVersion).Split(',')[0].Trim(); if (-not $t.IsEnabled_InitialValue) { $r.Tpm += ' (aus)' } }
    $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard
    $r.Vbs = $false; $r.CredGuard = $false
    if ($dg) { $r.Vbs = ([int]$dg.VirtualizationBasedSecurityStatus -eq 2); $r.CredGuard = (@($dg.SecurityServicesRunning) -contains 1) }

    # Protokolle / Funktionen
    $r.Smb1 = $false; try { $r.Smb1 = [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch { }
    $r.Smb1Feature = ''
    $r.PsV2 = 'nicht vorhanden'
    if ($r.ProductType -eq 1) {
        $f = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol; if ($f) { $r.Smb1Feature = [string]$f.State }
        $f = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root; if ($f) { $r.PsV2 = [string]$f.State }
    } else {
        $f = Get-WindowsFeature -Name FS-SMB1; if ($f) { $r.Smb1Feature = [string]$f.InstallState }
        $f = Get-WindowsFeature -Name PowerShell-V2; if ($f) { $r.PsV2 = [string]$f.InstallState }
    }
    $r.WDigest = & $rv 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
    $r.RunAsPPL = & $rv 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
    $r.Llmnr = & $rv 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
    $r.RdpDeny = & $rv 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
    $r.RdpNla = & $rv 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
    $r.TimeSource = ((& w32tm /query /source) | Select-Object -First 1) -replace '\s+$', ''

    # LAPS (Richtlinie auf dem Gerät)
    $lp = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'
    $r.Laps = [ordered]@{ Backup = & $rv $lp 'BackupDirectory'; Auto = & $rv $lp 'AutomaticAccountManagementEnabled'; AutoName = & $rv $lp 'AutomaticAccountManagementNameOrPrefix'; Account = & $rv $lp 'AdministratorAccountName'
                          Legacy = & $rv 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' 'AdmPwdEnabled' }

    # Lokale Konten und Administratoren (nicht auf DCs)
    $r.LocalUsers = @(); $r.Admins = @()
    if ($r.ProductType -ne 2) {
        $r.LocalUsers = @(Get-LocalUser | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Enabled = [bool]$_.Enabled; Sid = [string]$_.SID; LastLogon = $_.LastLogon; PasswordLastSet = $_.PasswordLastSet } })
        $adm = @(); try { $adm = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Class = [string]$_.ObjectClass; Source = [string]$_.PrincipalSource; Sid = [string]$_.SID } }) } catch { }
        if (-not $adm) {
            # Ersatzweg (Get-LocalGroupMember scheitert bei verwaisten SIDs)
            $gn = (Get-CimInstance Win32_Group -Filter "LocalAccount=True AND SID='S-1-5-32-544'").Name
            $g = [ADSI]"WinNT://$env:COMPUTERNAME/$gn,group"
            $adm = @($g.Invoke('Members') | ForEach-Object { $ap = [string]$_.GetType().InvokeMember('AdsPath', 'GetProperty', $null, $_, $null); [pscustomobject]@{ Name = ($ap -replace '^WinNT://', '' -replace '/', '\'); Class = ''; Source = ''; Sid = '' } })
        }
        $r.Admins = $adm
    }

    # Ereignisse: Start/Herunterfahren
    $r.Boots = @(& $ev 'System' @(12) 50 | Where-Object { $_.ProviderName -eq 'Microsoft-Windows-Kernel-General' } | Select-Object -First 10 | ForEach-Object { $_.TimeCreated })
    $r.Shutdowns = @(& $ev 'System' @(1074) 50 | Select-Object -First 10 | ForEach-Object { [pscustomobject]@{ Time = $_.TimeCreated; User = (& $prop $_ 6); Process = (Split-Path (& $prop $_ 0) -Leaf); Type = (& $prop $_ 4); Reason = (& $prop $_ 2) } })
    $r.Unexpected = @(& $ev 'System' @(41, 6008) 100 | ForEach-Object { $_.TimeCreated })
    $r.BugChecks = @(& $ev 'System' @(1001) 50 | Where-Object { $_.ProviderName -like '*WER-SystemErrorReporting*' -or $_.ProviderName -eq 'BugCheck' } | ForEach-Object { [pscustomobject]@{ Time = $_.TimeCreated; Text = (& $first $_.Message 300) } })
    $r.DiskErrors = @(& $ev 'System' @(7, 11, 51, 55, 153, 157) 200 | Where-Object { $_.ProviderName -match 'disk|ntfs|stor|iaStor|nvme' } | ForEach-Object { [pscustomobject]@{ Time = $_.TimeCreated; Id = $_.Id; Source = $_.ProviderName; Text = (& $first $_.Message 200) } })
    # Anmeldungen
    $fl = @(& $ev 'Security' @(4625) 3000)
    $r.FailedLogons = $fl.Count
    $r.FailedTop = @($fl | ForEach-Object { "$(& $prop $_ 5) von $(& $prop $_ 19)" } | Group-Object | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Name) ($($_.Count)x)" })
    $r.LogCleared = @(@(& $ev 'Security' @(1102) 20) + @(& $ev 'System' @(104) 20) | ForEach-Object { [pscustomobject]@{ Time = $_.TimeCreated; Log = $_.LogName; User = (& $first $_.Message 160) } })
    $r.NewServices = @(& $ev 'System' @(7045) 50 | ForEach-Object { [pscustomobject]@{ Time = $_.TimeCreated; Name = (& $prop $_ 0); Path = (& $prop $_ 1) } })
    # Funde, deren Bereinigung das Protokoll belegt, stehen getrennt. Ohne Prüfung zählt alles als Fund
    $dv = @(& $ev 'Microsoft-Windows-Windows Defender/Operational' @(1006, 1009, 1015, 1116, 1117, 1118, 1119) 500); $r.DefenderClean = 0; $r.DefenderCleanText = ''
    if ($Threat -and $dv.Count) { try { $c = & ([scriptblock]::Create($Threat)) $dv; if ($c -and $c.Clean.Count) { $dv = @($c.Bad); $r.DefenderClean = [int]$c.CleanFinds; $r.DefenderCleanText = (@($c.Names | Select-Object -First 5) -join ', ') } } catch { } }
    $r.DefenderHits = @($dv | Sort-Object TimeCreated -Descending | Select-Object -First 50 | ForEach-Object { [pscustomobject]@{ Time = $_.TimeCreated; Id = $_.Id; Text = (& $first $_.Message 300) } })
    # Letzte Benutzeranmeldungen (Winlogon 7001 = Anmeldung)
    $lg = @{}
    foreach ($e in @(& $ev 'System' @(7001) 500)) {
        $sid = & $prop $e 1; if (-not $sid) { continue }
        if (-not $lg.ContainsKey($sid)) { $nm = $sid; try { $nm = (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { }
            $lg[$sid] = [pscustomobject]@{ User = $nm; Last = $e.TimeCreated; Count = 0 } }
        $lg[$sid].Count++
    }
    $r.Logons = @($lg.Values | Sort-Object Last -Descending)
    if (-not $r.Logons) {
        $r.Logons = @(Get-CimInstance Win32_UserProfile -Filter 'Special=False' | Where-Object { $_.LastUseTime } | Sort-Object LastUseTime -Descending | Select-Object -First 10 | ForEach-Object {
            $nm = [string]$_.SID; try { $nm = (New-Object System.Security.Principal.SecurityIdentifier($_.SID)).Translate([System.Security.Principal.NTAccount]).Value } catch { }
            [pscustomobject]@{ User = $nm; Last = $_.LastUseTime; Count = 0 } })
    }
    # Anomalien: Fehler/kritische Ereignisse der letzten 24 h gegenüber dem Tagesmittel davor
    $err = @(@(try { Get-WinEvent -FilterHashtable @{ LogName = 'System'; Level = 1, 2; StartTime = $since } -MaxEvents 5000 -ErrorAction Stop } catch { }) + @(try { Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Level = 1, 2; StartTime = $since } -MaxEvents 5000 -ErrorAction Stop } catch { }))
    $d1 = (Get-Date).AddDays(-1)
    $recent = @($err | Where-Object { $_.TimeCreated -ge $d1 }); $before = @($err | Where-Object { $_.TimeCreated -lt $d1 })
    $prevSrc = @{}; foreach ($e in $before) { $prevSrc["$($e.ProviderName)|$($e.Id)"] = 1 }
    $r.ErrRecent = $recent.Count; $r.ErrAvg = 0.0; if ($Days -gt 1) { $r.ErrAvg = [math]::Round($before.Count / ($Days - 1), 1) }
    $r.ErrTop = @($recent | Group-Object { "$($_.ProviderName) $($_.Id)" } | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Name) ($($_.Count)x)" })
    $r.ErrNew = @($recent | Where-Object { -not $prevSrc.ContainsKey("$($_.ProviderName)|$($_.Id)") } | Group-Object { "$($_.ProviderName) $($_.Id)" } | Select-Object -First 8 | ForEach-Object { "$($_.Name) ($($_.Count)x): $(& $first $_.Group[0].Message 140)" })
    #<DIENSTKONTEN>#
    $r.SvcLogons = $lg.ToArray(); $r.SvcLogonGaps = $gap.ToArray()
    [pscustomobject]$r
}

function Get-DUDeviceHealthData {
    # Rohdaten aller Geräte per WinRM (parallel); nicht erreichbare Geräte mit Fehlertext
    param([Parameter(Mandatory)][string[]]$ComputerName, [hashtable]$Settings, [pscredential]$Credential)
    if (-not $Settings) { $Settings = Get-DUDeviceHealthSettings $null }
    $out = @(Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock (Add-DULogonScan (Add-DUAvDetection $script:DeviceHealthBlock)) -ArgumentList @([int]$Settings.Days, [int]$Settings.TempDays, $script:DUThreatBlock) -Credential $Credential)
    foreach ($o in $out) {
        if ($o.Ok -and $o.Data) { $d = $o.Data; $d | Add-Member -NotePropertyName Target -NotePropertyValue $o.ComputerName -Force; $d | Add-Member -NotePropertyName Error -NotePropertyValue $null -Force; $d }
        else { [pscustomobject]@{ Name = (([string]$o.ComputerName) -split '\.')[0].ToUpper(); Target = $o.ComputerName; Error = [string]$o.Error } }
    }
}

function Get-DUDeviceLapsAd {
    # Windows LAPS / Legacy LAPS je Computer aus dem AD (Ablaufzeit des Kennworts; das Kennwort selbst wird hier NICHT gelesen)
    param([string[]]$Name)
    $res = @{}
    try { $ctx = Get-DUAdContext } catch { return $res }
    foreach ($c in @(Search-DUAd -Base $ctx.Dn -Filter '(objectCategory=computer)' -Props 'name', 'msLAPS-PasswordExpirationTime', 'ms-Mcs-AdmPwdExpirationTime', 'msLAPS-EncryptedPassword')) {
        $n = ([string]$c.name).ToUpper(); if ($Name -and $n -notin $Name) { continue }
        $res[$n] = [pscustomobject]@{ Windows = (ConvertFrom-DUFileTime $c.'msLAPS-PasswordExpirationTime'); Legacy = (ConvertFrom-DUFileTime $c.'ms-Mcs-AdmPwdExpirationTime'); Encrypted = [bool]$c.'msLAPS-EncryptedPassword' }
    }
    $res
}

function Get-DUDeviceHealthFindings {
    <# Bewertet die Rohdaten. Ergebnis je Gerät und Prüfpunkt: Computer, Id, Bereich, Pruefung, Ampel, Wert, Empfehlung, Fix, Haertung, Doku #>
    param([Parameter(Mandatory)][object[]]$Data, [hashtable]$Settings, [hashtable]$Laps, [object]$Accounts, [datetime]$Now = (Get-Date))
    if (-not $Settings) { $Settings = Get-DUDeviceHealthSettings $null }
    if (-not $Laps) { $Laps = @{} }
    $out = New-Object System.Collections.Generic.List[object]
    $fmt = { param($d) if ($d) { ([datetime]$d).ToString('dd.MM.yyyy HH:mm') } else { '-' } }
    foreach ($d in $Data) {
        $pc = [string]$d.Name
        if ($pc -in @($Settings.Exclude)) { continue }
        $F = { param($id, $area, $check, $amp, $val, $rec, $fix)
            $fx = $null; if ($fix) { $fx = $script:DUDevFixes[$fix] }
            $hart = $false; if ($fx) { $hart = [bool]$fx.Hart }
            $ft = ''; if ($fix -eq 'Laps') { $ft = 'LAPS einrichten' } elseif ($fx -and $hart) { $ft = 'ja (Härtung)' } elseif ($fx) { $ft = 'ja' }
            $doc = [string]$script:DUDevDocs[$id]
            $out.Add([pscustomobject]@{ Computer = $pc; Target = [string]$d.Target; Id = $id; Bereich = $area; Pruefung = $check; Ampel = $amp; Wert = [string]$val; Empfehlung = $rec
                                        Fix = [string]$fix; FixText = $ft; Haertung = $hart; Doku = $doc }) }
        if ($d.Error) { & $F 'G00' 'Erreichbarkeit' 'Erreichbarkeit (WinRM)' 'Gelb' $d.Error 'Gerät nicht erreichbar oder WinRM gesperrt: Prüfungen fehlen. Gerät einschalten bzw. Menü Einrichtung (WinRM per GPO).' ''; continue }
        $isClient = ([int]$d.ProductType -eq 1); $isDc = ([int]$d.ProductType -eq 2)
        $art = 'Arbeitsstation'; if ($isDc) { $art = 'Domänencontroller' } elseif (-not $isClient) { $art = 'Server' }

        # --- Informationen
        & $F 'I00' 'Information' 'System' 'Info' "$($d.OS) $($d.DisplayVersion) (Build $($d.Build)), $art, $($d.Model), RAM $($d.RamGB) GB" '' ''
        $bt = @($d.Boots | ForEach-Object { & $fmt $_ }) -join '; '
        $sh = @($d.Shutdowns | Select-Object -First 5 | ForEach-Object { "$(& $fmt $_.Time) $($_.Type) durch $($_.User) ($($_.Process))" }) -join '; '
        & $F 'I02' 'Information' 'Start / Herunterfahren' 'Info' "Letzter Start: $(& $fmt $d.LastBoot) (läuft seit $($d.UptimeDays) Tagen). Starts: $(if ($bt) { $bt } else { '-' }). Herunterfahren/Neustart: $(if ($sh) { $sh } else { '-' })" '' ''
        $lo = @($d.Logons | Select-Object -First 8 | ForEach-Object { "$($_.User) $(& $fmt $_.Last)$(if ($_.Count) { " ($($_.Count)x)" })" }) -join '; '
        & $F 'I01' 'Information' "Letzte Anmeldungen ($($Settings.Days) Tage)" 'Info' $(if ($lo) { $lo } else { 'keine Anmeldung im Zeitraum' }) '' ''
        $ad = @($d.Admins | ForEach-Object { $_.Name }) -join '; '
        if (-not $isDc) { & $F 'I03' 'Information' 'Lokale Administratoren' 'Info' $(if ($ad) { $ad } else { '-' }) '' '' }

        # --- Betrieb
        $osOld = ($d.OS -match 'Windows (7|8|10)\b|Server 20(08|12|16)\b')
        & $F 'G01' 'Betrieb' 'Betriebssystem aktuell' $(if ($osOld) { 'Gelb' } else { 'Grün' }) "$($d.OS) $($d.DisplayVersion)" $(if ($osOld) { 'Version ohne bzw. bald ohne Sicherheitsupdates: Upgrade auf Windows 11 bzw. Windows Server 2025 planen.' } else { 'Unterstützte Version.' }) ''
        $up = [double]$d.UptimeDays
        if ($d.PendingReboot) { & $F 'G02' 'Betrieb' 'Neustart ausstehend' 'Gelb' "Neustart ausstehend, läuft seit $up Tagen" 'Updates werden erst nach dem Neustart wirksam. Neustart planen (Menü Computer › Neustart - das Tool startet nie ungefragt neu).' '' }
        elseif ($up -gt [double]$Settings.UptimeDays) { & $F 'G02' 'Betrieb' 'Laufzeit seit letztem Start' 'Gelb' "läuft seit $up Tagen" "Mindestens alle $($Settings.UptimeDays) Tage neu starten (Updates, Speicher)." '' }
        else { & $F 'G02' 'Betrieb' 'Laufzeit seit letztem Start' 'Grün' "läuft seit $up Tagen" 'In Ordnung.' '' }
        $fp = [double]$d.SysFreePct
        & $F 'G03' 'Betrieb' 'Freier Platz Systemlaufwerk' $(if ($fp -lt 5) { 'Rot' } elseif ($fp -lt [double]$Settings.FreePercent) { 'Gelb' } else { 'Grün' }) "$($d.SysFreeGB) GB frei von $($d.SysSizeGB) GB ($fp %)" $(if ($fp -lt [double]$Settings.FreePercent) { 'Platz schaffen: Temp leeren, Speicheroptimierung (Storage Sense) einschalten, alte Profile entfernen.' } else { 'In Ordnung.' }) $(if ($fp -lt [double]$Settings.FreePercent -and [int]$d.TempOldMB -gt 0) { 'ClearTemp' } else { '' })
        $tw = [int]$d.TempMB -ge [int]$Settings.TempWarnMB
        & $F 'G04' 'Betrieb' 'Temp-Ordner' $(if ($tw) { 'Gelb' } else { 'Grün' }) "$($d.TempMB) MB in $($d.TempDirs) Ordnern, davon $($d.TempOldMB) MB älter als $($Settings.TempDays) Tage" $(if ($tw) { "Temp-Dateien älter als $($Settings.TempDays) Tage löschen." } else { 'In Ordnung.' }) $(if ([int]$d.TempOldMB -gt 0) { 'ClearTemp' } else { '' })
        if ($d.LastHotfix) { $hd = [int](($Now - [datetime]$d.LastHotfix).TotalDays)
            & $F 'G20' 'Betrieb' 'Letztes installiertes Update' $(if ($hd -gt [int]$Settings.HotfixDays) { 'Gelb' } else { 'Grün' }) "$($d.LastHotfixId) am $(([datetime]$d.LastHotfix).ToString('dd.MM.yyyy')) (vor $hd Tagen)" $(if ($hd -gt [int]$Settings.HotfixDays) { 'Seit über einem Monat kein Update: Updates über DomainUpdate prüfen und installieren.' } else { 'In Ordnung.' }) '' }
        if (-not $isDc) { $ts = [string]$d.TimeSource; $bad = ($ts -match 'Local CMOS|Lokale CMOS|Free-running|Freilaufend' -or $ts -match '^time\.windows\.com')
            & $F 'G21' 'Betrieb' 'Zeitquelle' $(if ($bad) { 'Gelb' } else { 'Grün' }) $ts $(if ($bad) { 'Mitglieder sollen die Zeit vom Domänencontroller holen (Kerberos braucht max. 5 Minuten Abweichung).' } else { 'In Ordnung.' }) $(if ($bad) { 'TimeDomHier' } else { '' }) }

        # --- Schutz
        $df = $d.Defender
        if ($df -and $df.AV) {
            $sa = [int]$df.SigAge; $bad = (-not $df.RT) -or $sa -gt [int]$Settings.SigAgeDays
            $txt = "Echtzeitschutz $(if ($df.RT) { 'an' } else { 'AUS' }), Signaturen $sa Tag(e) alt, Manipulationsschutz $(if ($df.Tamper) { 'an' } else { 'aus' }), Modus $($df.Mode)"
            & $F 'G05' 'Schutz' 'Microsoft Defender' $(if (-not $df.RT) { 'Rot' } elseif ($bad) { 'Gelb' } else { 'Grün' }) $txt $(if (-not $df.RT) { 'Echtzeitschutz einschalten (bzw. per GPO-Vorlage Defender).' } elseif ($bad) { 'Signaturen aktualisieren.' } else { 'In Ordnung.' }) $(if ($sa -gt [int]$Settings.SigAgeDays) { 'SigUpdate' } else { '' })
        } elseif (@(Get-DUForeignAv $d.AvProducts)) { & $F 'G05' 'Schutz' 'Virenschutz' 'Info' "Fremdprodukt: $(@(Get-DUForeignAv $d.AvProducts) -join ', ')" 'Virenschutz eines anderen Herstellers aktiv - Aktualität dort prüfen.' '' }
        else { & $F 'G05' 'Schutz' 'Virenschutz' 'Rot' "kein aktiver Virenschutz gefunden$(if (@($d.AvProducts)) { " (erkannt: $(@($d.AvProducts) -join ', '))" })" 'Microsoft Defender einschalten bzw. Virenschutz installieren.' '' }
        $fo = @($d.FirewallOff)
        & $F 'G06' 'Schutz' 'Windows-Firewall' $(if ($fo) { 'Rot' } else { 'Grün' }) $(if ($fo) { "AUS für: $($fo -join ', ')" } else { 'alle Profile an' }) $(if ($fo) { 'Firewall in allen Profilen einschalten; Ausnahmen über Regeln statt Abschalten.' } else { 'In Ordnung.' }) $(if ($fo) { 'FirewallOn' } else { '' })
        if ($isClient) { & $F 'G07' 'Schutz' 'BitLocker Systemlaufwerk' $(if ($d.BitLocker -eq 'an') { 'Grün' } else { 'Gelb' }) $d.BitLocker $(if ($d.BitLocker -eq 'an') { 'In Ordnung.' } else { 'Arbeitsstationen (vor allem Notebooks) verschlüsseln; Wiederherstellungsschlüssel im AD sichern.' }) '' }
        else { & $F 'G07' 'Schutz' 'BitLocker Systemlaufwerk' 'Info' $d.BitLocker 'Bei Servern je nach Standort (Serverraum) und Sicherungskonzept entscheiden.' '' }
        $sb = $d.SecureBoot
        & $F 'G08' 'Schutz' 'Secure Boot / TPM' $(if ($sb -eq $true) { 'Grün' } elseif ($isClient) { 'Gelb' } else { 'Info' }) "Secure Boot $(if ($sb -eq $true) { 'an' } elseif ($sb -eq $false) { 'aus' } else { 'nicht unterstützt (BIOS-Modus)' }), TPM $($d.Tpm)" $(if ($sb -eq $true) { 'In Ordnung.' } else { 'Secure Boot im UEFI einschalten (schützt vor Bootkits); Voraussetzung u. a. für Windows 11 und BitLocker mit TPM.' }) ''
        & $F 'G16' 'Schutz' 'Virtualisierungsbasierte Sicherheit / Credential Guard' $(if ($d.CredGuard) { 'Grün' } else { 'Info' }) "VBS $(if ($d.Vbs) { 'läuft' } else { 'aus' }), Credential Guard $(if ($d.CredGuard) { 'läuft' } else { 'aus' })" $(if ($d.CredGuard) { 'In Ordnung.' } else { 'Credential Guard schützt Anmeldedaten vor Diebstahl (bei Windows 11 Enterprise/Education und Server 2025 meist Standard). Bei Pro-Lizenzen nicht verfügbar.' }) ''

        # --- Konten
        if (-not $isDc) {
            $an = [string]$Settings.AdminName
            $la = $Laps[$pc.ToUpper()]
            $pol = $d.Laps
            $winLaps = $la -and $la.Windows; $legLaps = $la -and $la.Legacy
            if ($winLaps) { & $F 'G11' 'Konten' 'Lokales Admin-Kennwort (LAPS)' 'Grün' "Windows LAPS aktiv, Kennwort im AD, läuft ab am $(& $fmt $la.Windows)$(if ($pol.Auto -eq 1) { ", Konto $($pol.AutoName) automatisch verwaltet" })" 'In Ordnung.' '' }
            elseif ($legLaps) { & $F 'G11' 'Konten' 'Lokales Admin-Kennwort (LAPS)' 'Gelb' "Altes Microsoft LAPS aktiv (läuft ab $(& $fmt $la.Legacy))" 'Auf Windows LAPS umstellen (eingebaut, verschlüsselt, verwaltet auf Windows 11 24H2/Server 2025 auch das Konto selbst).' 'Laps' }
            elseif ($pol.Backup) { & $F 'G11' 'Konten' 'Lokales Admin-Kennwort (LAPS)' 'Gelb' "LAPS-Richtlinie vorhanden (Ziel $($pol.Backup)), aber noch kein Kennwort im AD" 'Gerät hat die Richtlinie, sichert aber nicht: AD-Schema erweitert? Rechte für die OU gesetzt (Set-LapsADComputerSelfPermission)? gpupdate /force bzw. Ereignisprotokoll LAPS prüfen.' 'Laps' }
            else { & $F 'G11' 'Konten' 'Lokales Admin-Kennwort (LAPS)' 'Gelb' 'kein LAPS' "Kein automatisch wechselndes lokales Admin-Kennwort. Gleiche Kennwörter auf mehreren Geräten sind ein Hauptweg für Angreifer. Empfehlung: Windows LAPS mit eigenem Konto $an (Menü Sicherheit -> LAPS)." 'Laps' }
            $known = @('Administrator', $an) + @($Settings.AllowedAdmins) + @([string]$pol.AutoName)
            $extra = @($d.Admins | Where-Object { $nm = ($_.Name -split '\\')[-1]
                $_.Sid -notlike '*-500' -and $_.Sid -notlike '*-512' -and $_.Sid -notlike '*-519' -and $nm -notin $known -and $nm -notmatch '^(Domänen-Admins|Domain Admins|Organisations-Admins|Enterprise Admins|Administrator)$' -and -not ($pol.AutoName -and $nm -like "$($pol.AutoName)*") } | ForEach-Object { $_.Name })
            & $F 'G10' 'Konten' 'Weitere lokale Administratoren' $(if ($extra) { 'Gelb' } else { 'Grün' }) $(if ($extra) { $extra -join '; ' } else { 'nur Standard-Administratoren' }) $(if ($extra) { 'Normale Benutzer nicht in die lokale Gruppe Administratoren. Prüfen und entfernen (bzw. in Config DeviceHealth.AllowedAdmins als erlaubt eintragen).' } else { 'In Ordnung.' }) ''
            $bi = @($d.LocalUsers | Where-Object { $_.Sid -like '*-500' })[0]
            if ($bi) { & $F 'G12' 'Konten' 'Eingebautes Konto Administrator' $(if ($bi.Enabled -and -not $winLaps) { 'Gelb' } else { 'Grün' }) "$($bi.Name): $(if ($bi.Enabled) { 'aktiv' } else { 'deaktiviert' }), Kennwort gesetzt $(& $fmt $bi.PasswordLastSet)" $(if ($bi.Enabled -and -not $winLaps) { "Eingebautes Administrator-Konto deaktivieren und stattdessen ein eigenes, per LAPS verwaltetes Konto ($an) verwenden." } else { 'In Ordnung.' }) '' }
            $gu = @($d.LocalUsers | Where-Object { $_.Sid -like '*-501' })[0]
            if ($gu) { & $F 'G13' 'Konten' 'Gastkonto' $(if ($gu.Enabled) { 'Rot' } else { 'Grün' }) "$($gu.Name): $(if ($gu.Enabled) { 'AKTIV' } else { 'deaktiviert' })" $(if ($gu.Enabled) { 'Gastkonto deaktivieren.' } else { 'In Ordnung.' }) $(if ($gu.Enabled) { 'GuestOff' } else { '' }) }
        }

        # --- Dienste und Aufgaben unter Benutzerkonten: hier nur Clients, Server und DCs stehen in der AD-Prüfung (V1 bis V3)
        if ($isClient -and $d.PSObject.Properties['SvcLogons']) {
            $rk = @{ Admin = 0; AdminGmsa = 1; Unbekannt = 2; Person = 2; Dienst = 3 }
            $sl = @(foreach ($l in @($d.SvcLogons)) { if (-not $l) { continue }
                    $p = ([string]$l).Split("`t"); if ($p.Count -lt 4) { continue }
                    $inDom = [bool]($Accounts -and $p[3] -and $p[3].StartsWith("$($Accounts.DomainSid)-")); $u = if ($inDom) { $Accounts.Accounts[$p[3]] } else { $null }
                    $sam = if ($u) { $u.Sam } else { ($p[2] -split '\\')[-1] }
                    $kl = Get-DULogonClass -Sid $p[3] -Sam $sam -InDomain $inDom -Found ([bool]$u) -Admin ([bool]($u -and $u.Admin)) -Spn ([bool]($u -and $u.Spn))
                    if ($kl -ne 'Gmsa') { [pscustomobject]@{ Rang = $rk[$kl]; Text = "$($p[0]) '$($p[1])' ($(if ($kl -eq 'Unbekannt') { "$($p[2]), nicht auflösbar" } elseif ($inDom) { $sam } else { $p[2] }))" } } }) | Sort-Object Rang
            $gp = @($d.SvcLogonGaps | Where-Object { $_ }); $top = if ($sl) { @($sl)[0].Rang } else { 9 }
            $gt = if ($gp) { " (nicht lesbar: $($gp -join ', '))" } else { '' }
            & $F 'G22' 'Konten' 'Dienste und Aufgaben mit Benutzerkonto' $(if ($top -eq 0) { 'Rot' } elseif ($top -lt 3 -or $gp) { 'Gelb' } elseif ($sl) { 'Info' } else { 'Grün' }) "$(if ($sl) { Format-DULogonList @($sl | ForEach-Object Text) } else { 'keine' })$gt" $(if ($sl) { 'Wer den Computer übernimmt, kann gespeicherte Kennwörter auslesen. Administratorkonten gehören nie in Dienste oder Aufgaben eines Arbeitsplatzes. Abhilfe: SYSTEM oder ein eigenes Dienstkonto mit den nötigen Rechten, möglichst gMSA. Einzeln umstellen und testen.' } elseif ($gp) { 'Dienste oder Aufgaben ließen sich nicht lesen, das Ergebnis ist unvollständig.' } else { 'In Ordnung.' }) ''
        }

        # --- Härtung
        & $F 'G09' 'Härtung' 'SMBv1' $(if ($d.Smb1 -or $d.Smb1Feature -match '^(Enabled|Installed)$') { 'Rot' } else { 'Grün' }) "Server-SMB1 $(if ($d.Smb1) { 'an' } else { 'aus' }), Feature $(if ($d.Smb1Feature) { $d.Smb1Feature } else { '-' })" $(if ($d.Smb1 -or $d.Smb1Feature -match '^(Enabled|Installed)$') { 'SMBv1 abschalten (WannaCry/EternalBlue).' } else { 'In Ordnung.' }) $(if ($d.Smb1 -or $d.Smb1Feature -match '^(Enabled|Installed)$') { 'Smb1Off' } else { '' })
        & $F 'G14' 'Härtung' 'WDigest (Klartext-Kennwörter)' $(if ([string]$d.WDigest -eq '1') { 'Rot' } else { 'Grün' }) $(if ($null -eq $d.WDigest) { 'nicht gesetzt (Standard: aus)' } else { "UseLogonCredential = $($d.WDigest)" }) $(if ([string]$d.WDigest -eq '1') { 'WDigest-Zwischenspeicher abschalten (UseLogonCredential = 0).' } else { 'In Ordnung.' }) $(if ([string]$d.WDigest -eq '1') { 'WDigestOff' } else { '' })
        $ppl = ([string]$d.RunAsPPL -in '1', '2')
        & $F 'G15' 'Härtung' 'LSA-Schutz (RunAsPPL)' $(if ($ppl) { 'Grün' } else { 'Info' }) $(if ($ppl) { "an ($($d.RunAsPPL))" } else { 'aus' }) $(if ($ppl) { 'In Ordnung.' } else { 'Optional: LSA-Schutz einschalten (erschwert Auslesen von Kennwörtern). Vorher einzelne Geräte testen.' }) $(if ($ppl) { '' } else { 'LsaPpl' })
        $v2 = ([string]$d.PsV2 -match '^(Enabled|Installed)$')
        & $F 'G17' 'Härtung' 'Windows PowerShell 2.0' $(if ($v2) { 'Gelb' } else { 'Grün' }) $d.PsV2 $(if ($v2) { 'PowerShell 2.0 deaktivieren (wird von Microsoft entfernt, umgeht Protokollierung).' } else { 'In Ordnung.' }) $(if ($v2) { 'PsV2Off' } else { '' })
        & $F 'G18' 'Härtung' 'LLMNR (Multicast-Namensauflösung)' $(if ([string]$d.Llmnr -eq '0') { 'Grün' } else { 'Info' }) $(if ([string]$d.Llmnr -eq '0') { 'aus' } else { 'an (Standard)' }) $(if ([string]$d.Llmnr -eq '0') { 'In Ordnung.' } else { 'Optional: LLMNR abschalten (Angriffe mit gefälschten Namensantworten). Domänenweit am besten per GPO "Multicastnamensauflösung deaktivieren".' }) $(if ([string]$d.Llmnr -eq '0') { '' } else { 'LlmnrOff' })
        if ([string]$d.RdpDeny -eq '0') { $nla = ([string]$d.RdpNla -ne '0')
            & $F 'G19' 'Härtung' 'Remotedesktop mit NLA' $(if ($nla) { 'Grün' } else { 'Rot' }) "Remotedesktop an, NLA $(if ($nla) { 'an' } else { 'AUS' })" $(if ($nla) { 'In Ordnung.' } else { 'Netzwerkebenen-Authentifizierung einschalten.' }) $(if ($nla) { '' } else { 'RdpNla' }) }

        # --- Ereignisprotokolle / Anomalien
        $ux = @($d.Unexpected)
        & $F 'E01' 'Protokolle' "Unerwartete Neustarts ($($Settings.Days) Tage)" $(if ($ux.Count -ge 3) { 'Rot' } elseif ($ux.Count) { 'Gelb' } else { 'Grün' }) $(if ($ux) { "$($ux.Count)x: $(@($ux | Select-Object -First 5 | ForEach-Object { & $fmt $_ }) -join '; ')" } else { 'keine' }) $(if ($ux) { 'Stromausfall, Hardware (Netzteil, Überhitzung) oder Absturz: Ursache klären, ggf. USV prüfen.' } else { 'In Ordnung.' }) ''
        $bc = @($d.BugChecks)
        if ($bc) { & $F 'E02' 'Protokolle' 'Bluescreens (Abstürze)' 'Rot' "$($bc.Count)x, zuletzt $(& $fmt $bc[0].Time): $($bc[0].Text)" 'Treiber/BIOS aktualisieren, Speicher testen; Stopcode in der Anleitung nachschlagen.' '' }
        $de = @($d.DiskErrors)
        & $F 'E03' 'Protokolle' 'Datenträgerfehler' $(if ($de) { 'Rot' } else { 'Grün' }) $(if ($de) { "$($de.Count)x, z. B. $(& $fmt $de[0].Time) $($de[0].Source) $($de[0].Id): $($de[0].Text)" } else { 'keine' }) $(if ($de) { 'Datenträger kann ausfallen: Sicherung prüfen, SMART/Hersteller-Diagnose, ggf. tauschen.' } else { 'In Ordnung.' }) ''
        $fl = [int]$d.FailedLogons
        & $F 'E04' 'Protokolle' "Fehlgeschlagene Anmeldungen ($($Settings.Days) Tage)" $(if ($fl -ge 5 * [int]$Settings.FailedLogonWarn) { 'Rot' } elseif ($fl -ge [int]$Settings.FailedLogonWarn) { 'Gelb' } else { 'Grün' }) "$fl$(if ($d.FailedTop) { ': ' + (@($d.FailedTop) -join '; ') })" $(if ($fl -ge [int]$Settings.FailedLogonWarn) { 'Gehäufte Fehlanmeldungen: veraltete gespeicherte Kennwörter (Dienste, Laufwerke) oder Angriffsversuch. Konto und Quelle prüfen.' } else { 'In Ordnung.' }) ''
        $lc = @($d.LogCleared)
        if ($lc) { & $F 'E05' 'Protokolle' 'Ereignisprotokoll gelöscht' 'Rot' "$($lc.Count)x, zuletzt $(& $fmt $lc[0].Time) ($($lc[0].Log))" 'Löschen von Protokollen ist ein typisches Spurenverwischen. Wer hat gelöscht? Nur bei geplanter Wartung unbedenklich.' '' }
        $ns = @($d.NewServices)
        if ($ns) { & $F 'E06' 'Protokolle' "Neu installierte Dienste ($($Settings.Days) Tage)" 'Info' (@($ns | Select-Object -First 6 | ForEach-Object { "$(& $fmt $_.Time) $($_.Name) ($($_.Path))" }) -join '; ') 'Prüfen, ob jeder neue Dienst bekannt ist (Software-Installation/Update) - unbekannte Dienste können Schadsoftware sein.' '' }
        $dh = @($d.DefenderHits)
        if (-not $dh -and [int]$d.DefenderClean) { & $F 'E07' 'Protokolle' 'Defender-Funde, alle bereinigt' 'Info' "$([int]$d.DefenderClean)x: $($d.DefenderCleanText)" 'Laut Protokoll hat Defender jede Fundstelle gesäubert, in Quarantäne verschoben oder entfernt. Herkunft klären, vor allem wenn es öfter vorkommt.' '' }
        if ($dh) { & $F 'E07' 'Protokolle' 'Defender-Funde' 'Rot' "$($dh.Count)x, zuletzt $(& $fmt $dh[0].Time): $($dh[0].Text)$(if ([int]$d.DefenderClean) { ". Dazu $([int]$d.DefenderClean) nachweislich bereinigt: $($d.DefenderCleanText)" })" 'Fund prüfen (wurde er entfernt?), Herkunft klären, ggf. vollständige Überprüfung starten.' '' }
        $rc = [int]$d.ErrRecent; $avg = [double]$d.ErrAvg
        $spike = ($rc -ge 10 -and $rc -ge 3 * [math]::Max(1, $avg))
        & $F 'E08' 'Protokolle' 'Auffälligkeiten (Fehler letzte 24 h)' $(if ($spike) { 'Gelb' } elseif (@($d.ErrNew)) { 'Info' } else { 'Grün' }) "$rc Fehler in 24 h (sonst Ø $avg/Tag)$(if ($d.ErrTop) { '. Häufigste: ' + (@($d.ErrTop) -join '; ') })$(if ($d.ErrNew) { '. Neu aufgetreten: ' + (@($d.ErrNew) -join ' | ') })" $(if ($spike) { 'Deutlich mehr Fehler als üblich: häufigste Quellen ansehen (Systemdetails -> Ereignisse).' } elseif (@($d.ErrNew)) { 'Neue Fehlerquellen ansehen.' } else { 'Keine Auffälligkeit.' }) ''
    }
    $out
}

function Get-DUDeviceHealthCachePath([hashtable]$Config) { $WhatIfPreference = $false; $d = Join-Path (Get-DUVulnCacheDir $Config) 'DeviceHealth'; New-Item -ItemType Directory -Path $d -Force -WhatIf:$false | Out-Null; Join-Path $d 'letzte-pruefung.json' }

function Get-DUDeviceHealth {
    <#
    .SYNOPSIS  Geräte-Hygiene: Arbeitsstationen und Server per WinRM prüfen (Infos, Best Practices, Konten/LAPS, Härtung, Ereignis-Auffälligkeiten). Mit Ampel und Herstellerlink.
    .PARAMETER ComputerName  Geräte; ohne Angabe alle Computer aus dem AD (Arbeitsstationen und Server).
    .PARAMETER Cached        Ergebnis der letzten Prüfung anzeigen (ohne neue Abfrage).
    .EXAMPLE   Get-DUDeviceHealth -ComputerName PC02 | Format-Table Ampel, Bereich, Pruefung, Wert -AutoSize
    #>
    [CmdletBinding()] param([string[]]$ComputerName, [switch]$Cached, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential, [object[]]$Data)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath; $set = Get-DUDeviceHealthSettings $cfg; $cp = Get-DUDeviceHealthCachePath $cfg
    if ($Cached) { if (-not (Test-Path $cp)) { throw 'Noch keine Geräteprüfung vorhanden: Get-DUDeviceHealth ohne -Cached ausführen.' }
        $j = Get-Content $cp -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($f in @($j.Findings)) { if ($ComputerName -and $f.Computer -notin @($ComputerName | ForEach-Object { ($_ -split '\.')[0].ToUpper() })) { continue }; $f | Add-Member -NotePropertyName Geprueft -NotePropertyValue ([datetime]$j.Created) -Force; $f }; return }
    $lokal = Test-DULokal
    if (-not $Data) {
        if (-not $ComputerName -and $lokal) { $ComputerName = @($env:COMPUTERNAME) }   # Lokal-Update-Tool: nur dieser Computer
        if (-not $ComputerName) {
            $ctx = Get-DUAdContext
            $ComputerName = @(Search-DUAd -Base $ctx.Dn -Filter '(&(objectCategory=computer)(operatingSystem=Windows*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))' -Props 'dNSHostName', 'name' | ForEach-Object { if ($_.dNSHostName) { [string]$_.dNSHostName } else { [string]$_.name } })
        }
        Write-DULog "Geräteprüfung: $(@($ComputerName).Count) Gerät(e) per WinRM …"
        $Data = @(Get-DUDeviceHealthData -ComputerName $ComputerName -Settings $set -Credential $Credential)
    }
    $laps = if ($lokal) { @{} } else { Get-DUDeviceLapsAd -Name @($Data | ForEach-Object { ([string]$_.Name).ToUpper() }) }
    $acc = $null
    if (-not $lokal) { $sids = @($Data | Where-Object { [int]$_.ProductType -eq 1 } | ForEach-Object { @($_.SvcLogons) } | Where-Object { $_ } | ForEach-Object { ([string]$_).Split("`t")[-1] })
        if ($sids) { try { $acc = Get-DULogonAccount -Sid $sids } catch { Write-DULog "Dienstkonten nachschlagen: $($_.Exception.Message)" 'WARN' } } }
    $find = @(Get-DUDeviceHealthFindings -Data $Data -Settings $set -Laps $laps -Accounts $acc)
    if ($lokal) { $find = @(Update-DULokalDeviceFindings -Findings $find) }
    $order = @{ Rot = 0; Gelb = 1; Info = 2; 'Grün' = 3 }
    $find = @($find | Sort-Object Computer, @{ e = { if ($_.Bereich -eq 'Information') { -1 } else { $order[$_.Ampel] } } }, Id)
    # Bestehendes Ergebnis anderer Geräte behalten (Teilprüfung überschreibt nur die geprüften Geräte)
    $keep = @()
    if (Test-Path $cp) { try { $old = Get-Content $cp -Raw -Encoding UTF8 | ConvertFrom-Json; $now = @($find | ForEach-Object Computer | Sort-Object -Unique); $keep = @($old.Findings | Where-Object { $_.Computer -notin $now }) } catch { } }
    try { [pscustomobject]@{ Created = (Get-Date).ToString('o'); Findings = @($keep + $find) } | ConvertTo-Json -Depth 4 | Set-Content -Path $cp -Encoding UTF8 } catch { Write-DULog "Geräteprüfung speichern: $($_.Exception.Message)" 'WARN' }
    Write-DULog ("Geräteprüfung: {0} Gerät(e), {1} Rot, {2} Gelb" -f @($Data).Count, @($find | Where-Object Ampel -eq 'Rot').Count, @($find | Where-Object Ampel -eq 'Gelb').Count)
    $find
}

# ------------------------------ Korrekturen ------------------------------
$script:DeviceFixBlock = {
    param([string]$Fix, [hashtable]$P)
    $res = [ordered]@{ Server = $env:COMPUTERNAME; Fix = $Fix; Before = [ordered]@{}; Steps = @(); Reboot = $false }
    $rv = { param($p, $n) try { (Get-ItemProperty -Path $p -Name $n -ErrorAction Stop).$n } catch { $null } }
    $setDw = { param($p, $n, $v) $res.Before["$p|$n"] = & $rv $p $n; if (-not (Test-Path $p)) { New-Item -Path $p -Force | Out-Null }; New-ItemProperty -Path $p -Name $n -Value $v -PropertyType DWord -Force | Out-Null; $res.Steps += "$n = $v" }
    $isClient = ([int](Get-CimInstance Win32_OperatingSystem).ProductType -eq 1)
    if ($Fix -eq 'ClearTemp') {
        $cut = (Get-Date).AddDays(-[int]$P.TempDays); $n = 0; $bytes = 0.0; $fail = 0
        $dirs = New-Object System.Collections.Generic.List[string]; $dirs.Add((Join-Path $env:SystemRoot 'Temp'))
        foreach ($u in @(Get-ChildItem -Path (Join-Path $env:SystemDrive 'Users') -Directory -Force -ErrorAction SilentlyContinue)) { $p = Join-Path $u.FullName 'AppData\Local\Temp'; if (Test-Path -LiteralPath $p) { $dirs.Add($p) } }
        foreach ($p in $dirs) {
            foreach ($f in @(Get-ChildItem -LiteralPath $p -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt $cut })) {
                try { $len = $f.Length; Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop; $n++; $bytes += $len } catch { $fail++ } }
            foreach ($dd in @(Get-ChildItem -LiteralPath $p -Recurse -Directory -Force -ErrorAction SilentlyContinue | Sort-Object { $_.FullName.Length } -Descending)) {
                if ($dd.LastWriteTime -lt $cut -and -not @(Get-ChildItem -LiteralPath $dd.FullName -Force -ErrorAction SilentlyContinue)) { try { Remove-Item -LiteralPath $dd.FullName -Force -ErrorAction Stop } catch { } } }
        }
        $res.Steps += "$n Datei(en) gelöscht, $([math]::Round($bytes / 1MB)) MB frei$(if ($fail) { ", $fail gesperrt/übersprungen" })"
    }
    elseif ($Fix -eq 'SigUpdate') { Update-MpSignature -ErrorAction Stop; $res.Steps += "Signaturen aktualisiert: $((Get-MpComputerStatus).AntivirusSignatureVersion)" }
    elseif ($Fix -eq 'FirewallOn') { foreach ($pf in @(Get-NetFirewallProfile)) { $res.Before["FW|$($pf.Name)"] = [string]$pf.Enabled }
        Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True; $res.Steps += 'Firewall an (alle Profile)' }
    elseif ($Fix -eq 'Smb1Off') { $res.Before['SMB1|Server'] = [string](Get-SmbServerConfiguration).EnableSMB1Protocol
        Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -Confirm:$false; $res.Steps += 'SMB1-Server aus'
        if ($isClient) { $f = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol; if ($f -and $f.State -eq 'Enabled') { $res.Before['SMB1|Feature'] = 'Enabled'; Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart | Out-Null; $res.Steps += 'Feature SMB1Protocol deaktiviert'; $res.Reboot = $true } }
        else { $f = Get-WindowsFeature -Name FS-SMB1; if ($f -and $f.Installed) { $res.Before['SMB1|Feature'] = 'Installed'; Uninstall-WindowsFeature -Name FS-SMB1 | Out-Null; $res.Steps += 'Feature FS-SMB1 entfernt'; $res.Reboot = $true } } }
    elseif ($Fix -eq 'GuestOff') { $g = @(Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' })[0]; if ($g) { $res.Before["USER|$($g.Name)"] = [string]$g.Enabled; Disable-LocalUser -SID $g.SID; $res.Steps += "Gastkonto $($g.Name) deaktiviert" } }
    elseif ($Fix -eq 'WDigestOff') { & $setDw 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0 }
    elseif ($Fix -eq 'RdpNla') { & $setDw 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication' 1 }
    elseif ($Fix -eq 'TimeDomHier') { $tp = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'; $res.Before['W32|Type'] = & $rv $tp 'Type'; $res.Before['W32|NtpServer'] = & $rv $tp 'NtpServer'
        & w32tm /config /syncfromflags:domhier /update | Out-Null; Restart-Service w32time -Force; Start-Sleep -Seconds 2; & w32tm /resync /rediscover /nowait | Out-Null; $res.Steps += 'Zeit über Domänenhierarchie (NT5DS)' }
    elseif ($Fix -eq 'PsV2Off') {
        if ($isClient) { $f = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root; if ($f -and $f.State -eq 'Enabled') { $res.Before['PSV2|Feature'] = 'Enabled'; Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart | Out-Null; $res.Steps += 'PowerShell 2.0 deaktiviert' } }
        else { $f = Get-WindowsFeature -Name PowerShell-V2; if ($f -and $f.Installed) { $res.Before['PSV2|Feature'] = 'Installed'; Uninstall-WindowsFeature -Name PowerShell-V2 | Out-Null; $res.Steps += 'PowerShell 2.0 entfernt' } } }
    elseif ($Fix -eq 'LsaPpl') { & $setDw 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL' 1; $res.Reboot = $true }
    elseif ($Fix -eq 'LlmnrOff') { & $setDw 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 0 }
    else { throw "Unbekannte Korrektur $Fix" }
    if (-not $res.Steps) { $res.Steps += 'nichts zu tun (bereits erledigt)' }
    [pscustomobject]$res
}

function Get-DUDeviceHealthFixPlan {
    # Vorschau-Text einer Korrektur (testbar)
    param([Parameter(Mandatory)][string]$Fix, [string[]]$Computers, [hashtable]$Settings)
    if (-not $Settings) { $Settings = Get-DUDeviceHealthSettings $null }
    $fx = $script:DUDevFixes[$Fix]; if (-not $fx) { return $null }
    $lines = @(($fx.Text -replace '\{1\}', [string]$Settings.TempDays))
    if ($fx.Hart) { $lines += 'Härtung (optional): erst an einzelnen Geräten testen.' }
    if ($fx.Reboot) { $lines += 'Wirksam nach dem nächsten Neustart - das Tool startet NICHT selbst neu.' }
    if ($Computers) { $lines += "Geräte ($(@($Computers).Count)): $((@($Computers | Select-Object -First 25)) -join ', ')$(if (@($Computers).Count -gt 25) { ' …' })" }
    $lines
}

function Invoke-DUDeviceHealthFix {
    <#
    .SYNOPSIS  Korrektur zu einem Prüfpunkt der letzten Geräteprüfung ausführen (Vorschau mit -WhatIf, vorher Sicherung der alten Werte).
    .PARAMETER Id            Prüfpunkt (Spalte Id), z. B. G04 (Temp), G06 (Firewall), G09 (SMBv1).
    .PARAMETER ComputerName  Nur diese Geräte (sonst alle mit diesem Befund).
    .EXAMPLE   Invoke-DUDeviceHealthFix -Id G04 -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$Id, [string[]]$ComputerName, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath; $set = Get-DUDeviceHealthSettings $cfg
    $short = @($ComputerName | Where-Object { $_ } | ForEach-Object { ($_ -split '\.')[0].ToUpper() })
    $f = @(Get-DUDeviceHealth -Cached -Config $cfg | Where-Object { $_.Id -eq $Id -and $_.Fix -and (-not $short -or $_.Computer -in $short) })
    if (-not $f) { throw "Für Prüfpunkt '$Id' gibt es in der letzten Geräteprüfung keine Korrektur$(if ($short) { " auf $($short -join ', ')" })." }
    $fix = [string]$f[0].Fix
    if ($fix -eq 'Laps') { throw 'LAPS wird über Initialize-DULaps eingerichtet (Menü Sicherheit -> LAPS bzw. Geraete-Hygiene\LAPS-Einrichten.cmd).' }
    if ($f[0].Geprueft -and ((Get-Date) - [datetime]$f[0].Geprueft).TotalHours -gt 24) { Write-Warning "Die letzte Geräteprüfung ist älter als 24 Stunden ($($f[0].Geprueft)). Besser vorher neu prüfen." }
    $tg = @($f | ForEach-Object { if ($_.Target) { $_.Target } else { $_.Computer } } | Sort-Object -Unique)
    $plan = @(Get-DUDeviceHealthFixPlan -Fix $fix -Computers @($f | ForEach-Object Computer) -Settings $set)
    if (-not $PSCmdlet.ShouldProcess((($plan -join "`n") + "`n"), "$($f[0].Pruefung) korrigieren", 'Geräte-Korrektur')) { return }
    $out = @(Invoke-DUOnTargets -ComputerName $tg -ScriptBlock $script:DeviceFixBlock -ArgumentList @($fix, @{ TempDays = [int]$set.TempDays }) -Credential $Credential)
    $res = [ordered]@{ Id = $Id; Fix = $fix; Steps = @(); Errors = @(); Backup = $null; Reboot = @() }
    $res.Backup = Save-DUAdSnapshot -Name "Geraete_$fix" -Object @($out | Where-Object Ok | ForEach-Object { $_.Data }) -Config $cfg
    foreach ($o in $out) {
        if ($o.Ok) { $res.Steps += "$($o.ComputerName): $(@($o.Data.Steps) -join ', ')"; if ($o.Data.Reboot) { $res.Reboot += $o.ComputerName }; Write-DULog "$($o.ComputerName) : Geräte-Korrektur $fix | $(@($o.Data.Steps) -join ', ')" 'OK' }
        else { $res.Errors += "$($o.ComputerName): $($o.Error)"; Write-DULog "$($o.ComputerName) : Geräte-Korrektur $fix | FEHLER: $($o.Error)" 'ERROR' }
    }
    [pscustomobject]$res
}

$script:DeviceRestoreBlock = {
    param([object]$Before)
    $steps = @()
    foreach ($p in @($Before.PSObject.Properties)) {
        $k = [string]$p.Name; $v = $p.Value; $parts = $k.Split('|')
        if ($parts[0] -like 'HKLM:*') { if ($null -eq $v) { Remove-ItemProperty -Path $parts[0] -Name $parts[1] -ErrorAction SilentlyContinue; $steps += "$($parts[1]) entfernt" } else { Set-ItemProperty -Path $parts[0] -Name $parts[1] -Value $v; $steps += "$($parts[1]) = $v" } }
        elseif ($parts[0] -eq 'FW') { Set-NetFirewallProfile -Profile $parts[1] -Enabled $(if ([string]$v -eq 'True') { 'True' } else { 'False' }); $steps += "Firewall $($parts[1]) = $v" }
        elseif ($k -eq 'SMB1|Server') { Set-SmbServerConfiguration -EnableSMB1Protocol ([string]$v -eq 'True') -Force -Confirm:$false; $steps += "SMB1-Server = $v" }
        elseif ($k -eq 'SMB1|Feature') { if ($v -eq 'Enabled') { Enable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart | Out-Null } else { Install-WindowsFeature -Name FS-SMB1 | Out-Null }; $steps += 'SMB1-Feature wieder an (Neustart nötig)' }
        elseif ($k -eq 'PSV2|Feature') { if ($v -eq 'Enabled') { Enable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart | Out-Null } else { Install-WindowsFeature -Name PowerShell-V2 | Out-Null }; $steps += 'PowerShell 2.0 wieder an' }
        elseif ($parts[0] -eq 'USER') { if ([string]$v -eq 'True') { Enable-LocalUser -Name $parts[1]; $steps += "$($parts[1]) wieder aktiv" } }
        elseif ($parts[0] -eq 'W32') { if ($parts[1] -eq 'NtpServer' -and $v) { & w32tm /config "/manualpeerlist:$v" /syncfromflags:manual /update | Out-Null; Restart-Service w32time -Force; $steps += "NTP-Server $v" } }
    }
    if (-not $steps) { $steps = @('nichts zurückzusetzen') }
    $steps
}

function Restore-DUDeviceHealthFix {
    <#
    .SYNOPSIS  Macht eine Geräte-Korrektur rückgängig (alte Werte aus der Sicherung Cache\AdBackup\<Zeit>\Geraete_<Korrektur>.json).
    .EXAMPLE   Restore-DUDeviceHealthFix -Path 'C:\DomainUpdate\Cache\AdBackup\20261213_101500\Geraete_FirewallOn.json' -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$Path, [string[]]$ComputerName, [pscredential]$Credential)
    $j = @(Read-DUJsonArray -Path $Path)
    foreach ($e in $j) {
        if ($ComputerName -and $e.Server -notin @($ComputerName | ForEach-Object { ($_ -split '\.')[0].ToUpper() })) { continue }
        if (-not $PSCmdlet.ShouldProcess($e.Server, "Korrektur $($e.Fix) rückgängig machen ($(@($e.Before.PSObject.Properties).Count) Wert(e))")) { continue }
        $o = @(Invoke-DUOnTargets -ComputerName $e.Server -ScriptBlock $script:DeviceRestoreBlock -ArgumentList @(, $e.Before) -Credential $Credential)[0]
        if ($o.Ok) { Write-DULog "$($e.Server) : Rückgängig $($e.Fix) | $(@($o.Data) -join ', ')" 'OK' } else { Write-DULog "$($e.Server) : Rückgängig $($e.Fix) | FEHLER: $($o.Error)" 'ERROR' }
        [pscustomobject]@{ Computer = $e.Server; Fix = $e.Fix; Ok = $o.Ok; Steps = @($o.Data); Error = $o.Error }
    }
}

# ------------------------------ Windows LAPS / WS_Admin ------------------------------
function Test-DULapsSchema {
    <# .SYNOPSIS  Ist das AD-Schema für Windows LAPS (msLAPS-*) bzw. das alte Microsoft LAPS (ms-Mcs-AdmPwd) erweitert? #>
    [CmdletBinding()] param()
    $ctx = Get-DUAdContext
    $base = "CN=Schema,$($ctx.Config)"
    $w = @(Search-DUAd -Base $base -Filter '(lDAPDisplayName=msLAPS-Password)' -Props 'name' -Scope OneLevel).Count -gt 0
    $l = @(Search-DUAd -Base $base -Filter '(lDAPDisplayName=ms-Mcs-AdmPwd)' -Props 'name' -Scope OneLevel).Count -gt 0
    [pscustomobject]@{ WindowsLaps = $w; LegacyLaps = $l; Doku = $script:DUDevDocs.LAPS }
}

function Get-DULapsStatus {
    <# .SYNOPSIS  LAPS-Stand je Computer aus dem AD (Windows LAPS / altes LAPS / keins, Ablauf des Kennworts). Das Kennwort selbst wird NICHT gelesen. #>
    [CmdletBinding()] param([string[]]$ComputerName)
    $n = @($ComputerName | Where-Object { $_ } | ForEach-Object { ($_ -split '\.')[0].ToUpper() })
    $m = Get-DUDeviceLapsAd -Name $n
    foreach ($k in @($m.Keys | Sort-Object)) { $x = $m[$k]
        $st = 'kein LAPS'; if ($x.Windows) { $st = 'Windows LAPS' } elseif ($x.Legacy) { $st = 'altes LAPS' }
        $exp = $x.Windows; if (-not $exp) { $exp = $x.Legacy }
        [pscustomobject]@{ Computer = $k; LAPS = $st; Ablauf = $exp; Verschluesselt = $x.Encrypted } }
}

function Get-DULapsPolicyValues {
    # Registry-Werte der LAPS-Richtlinie (GPO, Computer). Quelle: Microsoft Learn "Configure policy settings for Windows LAPS" (testbar)
    param([string]$AccountName = 'WS_Admin', [int]$PasswordAgeDays = 30, [int]$PasswordLength = 16, [int]$Complexity = 4, [switch]$NoAutoAccount)
    $k = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS'
    $v = New-Object System.Collections.Generic.List[object]
    $add = { param($n, $t, $val, $txt) $v.Add([pscustomobject]@{ Key = $k; ValueName = $n; Type = $t; Value = $val; Text = $txt }) }
    & $add 'BackupDirectory' 'DWord' 2 'Kennwort im Active Directory sichern'
    & $add 'PasswordAgeDays' 'DWord' $PasswordAgeDays "Kennwort alle $PasswordAgeDays Tage wechseln"
    & $add 'PasswordLength' 'DWord' $PasswordLength "Kennwortlänge $PasswordLength"
    & $add 'PasswordComplexity' 'DWord' $Complexity 'Groß-/Kleinbuchstaben, Ziffern, Sonderzeichen'
    & $add 'ADPasswordEncryptionEnabled' 'DWord' 1 'Kennwort im AD verschlüsselt (nur berechtigte Admins können es lesen)'
    & $add 'PostAuthenticationActions' 'DWord' 3 'Nach Benutzung: Kennwort neu setzen und abmelden'
    & $add 'PostAuthenticationResetDelay' 'DWord' 24 'Frist nach Benutzung: 24 Stunden'
    if (-not $NoAutoAccount) {
        & $add 'AutomaticAccountManagementEnabled' 'DWord' 1 "Konto $AccountName automatisch anlegen und verwalten (Windows 11 24H2 / Server 2025)"
        & $add 'AutomaticAccountManagementTarget' 'DWord' 1 'eigenes Konto statt eingebautem Administrator'
        & $add 'AutomaticAccountManagementNameOrPrefix' 'String' $AccountName "Kontoname $AccountName"
        & $add 'AutomaticAccountManagementEnableAccount' 'DWord' 1 'Konto aktiv'
        & $add 'AutomaticAccountManagementRandomizeName' 'DWord' 0 'Name bleibt fest'
    }
    $v
}

function Initialize-DULaps {
    <#
    .SYNOPSIS  Windows LAPS einrichten: (optional) AD-Schema erweitern, Rechte für die OUs setzen, GPO 'DomainUpdate - LAPS' mit eigenem Admin-Konto (Standard WS_Admin) anlegen und verknüpfen.
               Auf Windows 11 24H2 / Server 2025 legt Windows das Konto selbst an, setzt ein zufälliges Kennwort je Gerät und wechselt es regelmäßig.
    .PARAMETER OrgUnit       OUs mit den Computern (DN), z. B. OU=Computer,DC=contoso,DC=local
    .PARAMETER UpdateSchema  AD-Schema für Windows LAPS erweitern (einmalig, nicht rückgängig zu machen, Mitglied von Schema-Admins nötig).
    .EXAMPLE   Initialize-DULaps -OrgUnit 'OU=Computer,DC=contoso,DC=local' -UpdateSchema -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string[]]$OrgUnit, [switch]$UpdateSchema, [string]$AccountName = 'WS_Admin', [int]$PasswordAgeDays = 30, [int]$PasswordLength = 16,
          [string]$GpoName = 'DomainUpdate - LAPS', [switch]$NoAutoAccount, [string]$ConfigPath, [hashtable]$Config)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $sch = Test-DULapsSchema
    $vals = @(Get-DULapsPolicyValues -AccountName $AccountName -PasswordAgeDays $PasswordAgeDays -PasswordLength $PasswordLength -NoAutoAccount:$NoAutoAccount)
    $gpo = @(Get-DUGpo -Name $GpoName)[0]
    $plan = @()
    if (-not $sch.WindowsLaps) { if ($UpdateSchema) { $plan += 'AD-Schema für Windows LAPS erweitern (Update-LapsADSchema) - EINMALIG, NICHT rückgängig zu machen (von Microsoft so vorgesehen).' } else { $plan += 'AD-Schema ist NOCH NICHT erweitert: mit -UpdateSchema erweitern (sonst wirkt die Richtlinie nicht).' } }
    foreach ($ou in $OrgUnit) { $plan += "Computer in $ou dürfen ihr Kennwort ins AD schreiben (Set-LapsADComputerSelfPermission)." }
    $plan += "GPO '$GpoName' $(if ($gpo) { 'aktualisieren (vorher Sicherung)' } else { 'anlegen' }) und mit den OUs verknüpfen:"
    $plan += @($vals | ForEach-Object { "  - $($_.Text)" })
    $plan += 'Kennwort anzeigen: Get-DULapsPassword bzw. Menü Sicherheit -> LAPS-Kennwort (nur Domänen-Admins).'
    if ($sch.LegacyLaps) { $plan += 'Hinweis: Altes Microsoft LAPS ist im Schema vorhanden. Beide dürfen nicht dasselbe Konto verwalten - altes LAPS (AdmPwd-GPO/Client) danach abschalten.' }
    Write-DULog "LAPS-Einrichtung: $($plan -join ' | ')"
    if (-not $PSCmdlet.ShouldProcess((($plan -join "`n") + "`n"), 'Windows LAPS einrichten', 'LAPS')) { return [pscustomobject]@{ Plan = $plan; SchemaOk = $sch.WindowsLaps; GpoName = $GpoName } }
    if (-not $sch.WindowsLaps -and -not $UpdateSchema) { throw 'Das AD-Schema ist nicht für Windows LAPS erweitert. Erneut mit -UpdateSchema ausführen (Mitglied von Schema-Admins).' }
    Assert-DUModule LAPS; Assert-DUModule GroupPolicy
    $steps = @()
    if (-not $sch.WindowsLaps) { Update-LapsADSchema -Confirm:$false -ErrorAction Stop; $steps += 'AD-Schema erweitert'; Start-Sleep -Seconds 5 }
    foreach ($ou in $OrgUnit) { Set-LapsADComputerSelfPermission -Identity $ou -ErrorAction Stop | Out-Null; $steps += "Rechte gesetzt: $ou" }
    if (-not $gpo) { $null = New-DUGpo -Name $GpoName -LinkTo $OrgUnit -Status 'UserSettingsDisabled' -Comment 'Windows LAPS (DomainUpdate)' -Confirm:$false; Start-Sleep -Seconds 2; $steps += "GPO '$GpoName' angelegt und verknüpft" }
    else {
        try { Backup-DUGpo -Name $GpoName -Comment 'vor LAPS-Einrichtung' -Config $cfg | Out-Null } catch { throw "Sicherung fehlgeschlagen - keine Änderung ($($_.Exception.Message))" }
        foreach ($ou in $OrgUnit) { if (@($gpo.LinkTargets) -notcontains $ou) { try { New-GPLink -Name $GpoName -Target $ou -LinkEnabled Yes -ErrorAction Stop | Out-Null; $steps += "verknüpft: $ou" } catch { $steps += "Verknüpfung $ou`: $($_.Exception.Message)" } } }
    }
    foreach ($v in $vals) { Set-GPRegistryValue -Name $GpoName -Key $v.Key -ValueName $v.ValueName -Type $v.Type -Value $v.Value -ErrorAction Stop | Out-Null }
    $steps += "$($vals.Count) LAPS-Einstellungen gesetzt (gilt nach gpupdate bzw. spätestens 90 Minuten)"
    foreach ($s in $steps) { Write-DULog "LAPS | $s" 'OK' }
    [pscustomobject]@{ Plan = $plan; Steps = $steps; GpoName = $GpoName }
}

function Get-DULapsPassword {
    <# .SYNOPSIS  Zeigt das aktuelle LAPS-Kennwort eines Computers (Get-LapsADPassword; nur berechtigte Admins). Wird NICHT protokolliert. #>
    [CmdletBinding()] param([Parameter(Mandatory)][string[]]$ComputerName)
    Assert-DUModule LAPS
    foreach ($c in $ComputerName) { $n = ($c -split '\.')[0]
        try { $p = Get-LapsADPassword -Identity $n -AsPlainText -ErrorAction Stop
              Write-DULog "LAPS-Kennwort für $n angezeigt (Kennwort nicht protokolliert)."
              [pscustomobject]@{ Computer = $n; Konto = [string]$p.Account; Kennwort = [string]$p.Password; Gesetzt = $p.PasswordUpdateTime; Ablauf = $p.ExpirationTimestamp; Quelle = [string]$p.Source } }
        catch { [pscustomobject]@{ Computer = $n; Konto = ''; Kennwort = ''; Gesetzt = $null; Ablauf = $null; Quelle = "Fehler: $($_.Exception.Message)" } } }
}

function Reset-DULapsPassword {
    <# .SYNOPSIS  LAPS-Kennwort auf den Geräten sofort neu setzen lassen (Reset-LapsPassword per WinRM), z. B. nach Benutzung. #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')] param([Parameter(Mandatory)][string[]]$ComputerName, [pscredential]$Credential)
    if (-not $PSCmdlet.ShouldProcess(($ComputerName -join ', '), 'LAPS-Kennwort neu setzen')) { return }
    foreach ($o in @(Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock { Reset-LapsPassword -ErrorAction Stop; 'neu gesetzt' } -Credential $Credential)) {
        Write-DULog "$($o.ComputerName) : LAPS-Kennwort $(if ($o.Ok) { 'neu gesetzt' } else { "FEHLER: $($o.Error)" })" $(if ($o.Ok) { 'OK' } else { 'ERROR' })
        [pscustomobject]@{ Computer = $o.ComputerName; Ok = $o.Ok; Error = $o.Error } }
}

function New-DUPassword([int]$Length = 20) {
    $chars = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!$%&*+-=?#'
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $b = New-Object byte[] $Length; $rng.GetBytes($b)
    $s = -join ($b | ForEach-Object { $chars[$_ % $chars.Count] })
    # mindestens je ein Zeichen aus jeder Klasse
    $s.Substring(0, $Length - 4) + 'K' + 'm' + '7' + '#'
}

$script:LocalAdminBlock = {
    param([string]$Name, [string]$Password, [bool]$Reset)
    $os = Get-CimInstance Win32_OperatingSystem
    if ([int]$os.ProductType -eq 2) { throw 'Domänencontroller haben keine lokalen Konten.' }
    $auto = $null; try { $auto = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS' -ErrorAction Stop).AutomaticAccountManagementEnabled } catch { }
    if ([string]$auto -eq '1') { throw 'Windows LAPS verwaltet hier bereits automatisch ein Admin-Konto - kein zusätzliches Konto angelegt.' }
    $sec = ConvertTo-SecureString $Password -AsPlainText -Force
    $u = Get-LocalUser -Name $Name -ErrorAction SilentlyContinue
    $st = ''
    if (-not $u) { New-LocalUser -Name $Name -Password $sec -Description 'Lokaler Admin (DomainUpdate)' -PasswordNeverExpires:$false -AccountNeverExpires | Out-Null; $st = 'angelegt' }
    elseif ($Reset) { $u | Set-LocalUser -Password $sec; $st = 'Kennwort neu gesetzt' }
    else { return [pscustomobject]@{ Status = 'vorhanden (unverändert)'; NewPassword = $false } }
    $gn = (Get-CimInstance Win32_Group -Filter "LocalAccount=True AND SID='S-1-5-32-544'").Name
    try { Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $Name -ErrorAction Stop } catch { if ($_.Exception.Message -notmatch 'bereits|already') { & net localgroup "$gn" $Name /add | Out-Null } }
    [pscustomobject]@{ Status = "$st, Mitglied von $gn"; NewPassword = $true }
}

function New-DULocalAdmin {
    <#
    .SYNOPSIS  NOTLÖSUNG ohne LAPS: legt auf den Geräten ein lokales Admin-Konto (Standard WS_Admin) mit eigenem Zufallskennwort je Gerät an.
               Die Kennwörter werden NUR EINMAL zurückgegeben/angezeigt - nicht gespeichert, nicht protokolliert. Empfohlen ist Windows LAPS (Initialize-DULaps).
    .EXAMPLE   New-DULocalAdmin -ComputerName PC02 -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string[]]$ComputerName, [string]$Name = 'WS_Admin', [switch]$ResetPassword, [pscredential]$Credential)
    if (-not $PSCmdlet.ShouldProcess(($ComputerName -join ', '), "lokales Admin-Konto $Name $(if ($ResetPassword) { 'anlegen bzw. Kennwort neu setzen' } else { 'anlegen' })")) { return }
    foreach ($c in $ComputerName) {
        $pw = New-DUPassword 20
        $o = @(Invoke-DUOnTargets -ComputerName $c -ScriptBlock $script:LocalAdminBlock -ArgumentList @($Name, $pw, [bool]$ResetPassword) -Credential $Credential)[0]
        if ($o.Ok) { Write-DULog "$c : lokales Konto $Name | $($o.Data.Status) (Kennwort nicht protokolliert)" 'OK'
            [pscustomobject]@{ Computer = $c; Konto = $Name; Kennwort = $(if ($o.Data.NewPassword) { $pw } else { '' }); Status = $o.Data.Status } }
        else { Write-DULog "$c : lokales Konto $Name | FEHLER: $($o.Error)" 'ERROR'; [pscustomobject]@{ Computer = $c; Konto = $Name; Kennwort = ''; Status = "Fehler: $($o.Error)" } }
        $pw = $null
    }
}

# ------------------------------ Bericht ------------------------------
function Export-DUDeviceHealthReport {
    <#
    .SYNOPSIS  Bericht der Geräteprüfung (HTML/PDF/CSV) je Gerät mit Ampel, Empfehlung und Herstellerlink.
    .EXAMPLE   Export-DUDeviceHealthReport -Cached -Format Html,Pdf -Open
    #>
    [CmdletBinding()]
    param([string[]]$ComputerName, [ValidateSet('Html', 'Pdf', 'Csv')][string[]]$Format = @('Html', 'Csv'), [string]$Path, [switch]$Open, [switch]$Cached, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $ga = @{ Config = $cfg }; if ($ComputerName) { $ga.ComputerName = $ComputerName }; if ($Cached) { $ga.Cached = $true } elseif ($Credential) { $ga.Credential = $Credential }
    $find = @(Get-DUDeviceHealth @ga)
    if (-not $Path) { $Path = Join-Path $cfg.Reporting.OutputPath ("Geraete-Pruefung_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmm')) }
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    $files = @()
    if ('Csv' -in $Format) { $f1 = Join-Path $Path 'Geraete-Pruefung.csv'; $find | Select-Object Computer, Id, Ampel, Bereich, Pruefung, Wert, Empfehlung, FixText, Doku | Export-Csv -Path $f1 -Delimiter ';' -NoTypeInformation -Encoding UTF8; $files += $f1 }
    if ('Html' -in $Format -or 'Pdf' -in $Format) {
        $enc = { param($t) [Net.WebUtility]::HtmlEncode([string]$t) }
        $col = @{ Rot = '#EF9A9A'; Gelb = '#FFE082'; 'Grün' = '#A5D6A7'; Info = '#E3F2FD' }
        $sum = foreach ($g in @($find | Group-Object Computer)) {
            $r = @($g.Group | Where-Object Ampel -eq 'Rot').Count; $y = @($g.Group | Where-Object Ampel -eq 'Gelb').Count
            $a = 'Grün'; if ($r) { $a = 'Rot' } elseif ($y) { $a = 'Gelb' }
            "<tr><td style='background:$($col[$a]);font-weight:600'>$a</td><td><a href='#$(& $enc $g.Name)'>$(& $enc $g.Name)</a></td><td>$r</td><td>$y</td></tr>" }
        $sec = foreach ($g in @($find | Group-Object Computer)) {
            "<h2 id='$(& $enc $g.Name)'>$(& $enc $g.Name)</h2><table><tr><th>Ampel</th><th>Bereich</th><th>Prüfung</th><th>Ergebnis</th><th>Empfehlung</th><th>Korrektur / Anleitung</th></tr>" + ((@($g.Group | ForEach-Object {
                $lnk = ''; if ($_.Doku) { $lnk = "<a href='$(& $enc $_.Doku)'>Anleitung (Microsoft)</a>" }
                "<tr><td style='background:$($col[$_.Ampel]);font-weight:600'>$($_.Ampel)</td><td>$(& $enc $_.Bereich)</td><td>$(& $enc $_.Pruefung)<br><span class='m'>$($_.Id)</span></td><td>$(& $enc $_.Wert)</td><td>$(& $enc $_.Empfehlung)</td><td>$(if ($_.FixText) { "per Tool: $(& $enc $_.FixText)<br>" })$lnk</td></tr>" })) -join '') + '</table>' }
        $html = @"
<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>Geräte-Prüfung</title><style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222;font-size:13px}h1{color:#1f4e79}h2{background:#1f4e79;color:#fff;padding:6px 10px;margin-top:28px}
table{border-collapse:collapse;margin:6px 0 12px;width:100%}td,th{border:1px solid #ccc;padding:4px 7px;text-align:left;vertical-align:top}th{background:#eef3f8}.m{color:#777;font-size:11px}
@media print{body{margin:0;font-size:10px}table{font-size:9px}tr{page-break-inside:avoid}td{print-color-adjust:exact;-webkit-print-color-adjust:exact}}@page{size:A4 landscape;margin:10mm}
</style></head><body><h1>Geräte-Hygiene: Arbeitsstationen und Server</h1><p class="m">Erstellt $(Get-Date -Format 'dd.MM.yyyy HH:mm') mit DomainUpdate - Domäne $(& $enc $env:USERDNSDOMAIN)</p>
<table style="width:auto"><tr><th>Ampel</th><th>Gerät</th><th>Rot</th><th>Gelb</th></tr>$($sum -join '')</table>
$($sec -join "`n")
<p class="m">Korrekturen im Menü Prüfen und Überwachen bzw. mit Geraete-Hygiene\Geraete-Korrektur.cmd (immer Vorschau, Rückfrage, Sicherung der alten Werte unter Cache\AdBackup; rückgängig mit Restore-DUDeviceHealthFix). Härtungen sind optional. Das Tool startet nie selbst neu.</p>
</body></html>
"@
        $hf = Join-Path $Path 'Geraete-Pruefung.html'
        [IO.File]::WriteAllText($hf, $html, (New-Object Text.UTF8Encoding($true)))
        if ('Html' -in $Format) { $files += $hf }
        if ('Pdf' -in $Format) { try { $files += (ConvertTo-DUPdf -HtmlPath $hf -PdfPath (Join-Path $Path 'Geraete-Pruefung.pdf')).FullName } catch { Write-DULog "PDF: $($_.Exception.Message)" 'WARN' } }
    }
    if ($Open) { $h = @($files | Where-Object { $_ -like '*.html' })[0]; if ($h) { Start-Process $h } }
    Get-Item -LiteralPath $Path
}
