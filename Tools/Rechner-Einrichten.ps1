<#
    DomainUpdate - Notfall-Einrichtung für schwierige Rechner (manuell AM RECHNER als Administrator ausführen)
    Für Rechner, bei denen GPO/Push nicht greift: nicht in der Domäne, anderes Subnetz, Netzwerkprofil "Öffentlich",
    Firewall blockiert, nur lokale Konten ...

    Macht (jeder Schritt einzeln abgesichert, Protokoll unter C:\ProgramData\DomainUpdate\Setup):
      1. Netzwerkprofil Öffentlich -> Privat (Domänennetz bleibt unverändert)
      2. WinRM einschalten (Dienst automatisch, HTTP-Listener, PowerShell-Remoting)
      3. Firewall: WinRM 5985 (optional 5986) und Ping nur vom Update-Server / Subnetz, in ALLEN Profilen
      4. LocalAccountTokenFilterPolicy = 1 (lokale Administratoren dürfen remote mit vollen Rechten - nötig ohne Domäne)
      5. optional Wake-on-LAN (Netzwerkkarte, Schnellstart aus)
      6. Diagnose und Hinweise, was auf dem Update-Server noch zu tun ist

    Beispiele:
      .\Rechner-Einrichten.ps1 -ServerIP 192.168.1.3
      .\Rechner-Einrichten.ps1 -ServerIP 192.168.1.3,192.168.1.0/24 -WakeOnLan
      .\Rechner-Einrichten.ps1 -Diagnose
#>
param(
    [string[]]$ServerIP,
    [switch]$NoPrivateProfile,
    [ValidateSet('Auto', 'Ja', 'Nein')][string]$LocalAdminRemote = 'Auto',
    [switch]$WakeOnLan,
    [switch]$NoPing,
    [switch]$Https,
    [switch]$Diagnose
)
$ErrorActionPreference = 'Continue'
$logDir = 'C:\ProgramData\DomainUpdate\Setup'
New-Item -ItemType Directory -Path $logDir -Force | Out-Null
$log = Join-Path $logDir ("Rechner-Einrichten_{0}.log" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
$script:sum = New-Object System.Collections.Generic.List[object]
function Say([string]$Text, [string]$Level = 'INFO') {
    $line = '{0:HH:mm:ss} [{1,-5}] {2}' -f (Get-Date), $Level, $Text
    Add-Content -Path $log -Value $line -Encoding UTF8
    $c = @{ INFO = 'Gray'; OK = 'Green'; WARN = 'Yellow'; ERROR = 'Red'; STEP = 'Cyan' }[$Level]
    Write-Host $line -ForegroundColor $c
}
function Step([string]$Name, [scriptblock]$Body) {
    Say "--- $Name" 'STEP'
    try { & $Body; $script:sum.Add([pscustomobject]@{ Schritt = $Name; Ergebnis = 'OK' }) }
    catch { Say "$Name fehlgeschlagen: $($_.Exception.Message)" 'ERROR'; $script:sum.Add([pscustomobject]@{ Schritt = $Name; Ergebnis = "FEHLER: $($_.Exception.Message)" }) }
}

$isAdmin = (New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Bitte als Administrator ausführen.' -ForegroundColor Red; return }
$cs = Get-CimInstance Win32_ComputerSystem
$inDomain = [bool]$cs.PartOfDomain
$ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '169.254*' -and $_.IPAddress -ne '127.0.0.1' })
Say "Rechner $env:COMPUTERNAME | $(if ($inDomain) { "Domäne $($cs.Domain)" } else { "KEINE Domäne (Arbeitsgruppe $($cs.Workgroup))" }) | IPv4 $(($ips | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" }) -join ', ')"
Say "Protokoll: $log"

if (-not $Diagnose) {
    $ra = @($ServerIP | ForEach-Object { $_ -split '[,; ]+' } | Where-Object { $_ })
    if (-not $ra) { Say 'Keine Server-IP angegeben - Firewall wird für ALLE Absender geöffnet (nicht empfohlen).' 'WARN'; $ra = @('Any') }

    if (-not $NoPrivateProfile) {
        Step 'Netzwerkprofil' {
            foreach ($p in @(Get-NetConnectionProfile)) {
                if ($p.NetworkCategory -eq 'Public') { Set-NetConnectionProfile -InterfaceIndex $p.InterfaceIndex -NetworkCategory Private -ErrorAction Stop; Say "$($p.InterfaceAlias) ($($p.Name)): Öffentlich -> Privat" 'OK' }
                else { Say "$($p.InterfaceAlias) ($($p.Name)): $($p.NetworkCategory) - bleibt" }
            }
        }
    }

    Step 'WinRM einschalten' {
        Set-Service WinRM -StartupType Automatic
        Start-Service WinRM
        try { Enable-PSRemoting -Force -SkipNetworkProfileCheck -ErrorAction Stop | Out-Null }
        catch { Say "Enable-PSRemoting: $($_.Exception.Message) - versuche winrm quickconfig" 'WARN'; & winrm.cmd quickconfig -quiet -force 2>&1 | ForEach-Object { Say "  $_" } }
        $l = @(Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue | Where-Object { $_.Keys -contains 'Transport=HTTP' })
        if (-not $l) { New-Item -Path WSMan:\localhost\Listener -Transport HTTP -Address * -Force | Out-Null; Say 'HTTP-Listener angelegt' 'OK' }
        if ($Https) {
            $h = @(Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue | Where-Object { $_.Keys -contains 'Transport=HTTPS' })
            if (-not $h) {
                $cert = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME -CertStoreLocation Cert:\LocalMachine\My
                New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $cert.Thumbprint -Force | Out-Null
                Say "HTTPS-Listener mit eigenem Zertifikat angelegt ($($cert.Thumbprint))" 'OK'
            }
        }
        Say 'WinRM-Dienst läuft, Remoting eingeschaltet' 'OK'
    }

    Step 'Firewall' {
        foreach ($n in 'DomainUpdate-WinRM-Setup', 'DomainUpdate-WinRM-Setup-HTTPS', 'DomainUpdate-Ping-Setup') { Remove-NetFirewallRule -Name $n -ErrorAction SilentlyContinue }
        New-NetFirewallRule -Name 'DomainUpdate-WinRM-Setup' -DisplayName 'DomainUpdate WinRM 5985 (Einrichtung, alle Profile)' -Direction Inbound -Protocol TCP -LocalPort 5985 -RemoteAddress $ra -Profile Any -Action Allow -ErrorAction Stop | Out-Null
        Say "WinRM 5985 erlaubt von $($ra -join ', ') (alle Profile)" 'OK'
        if ($Https) { New-NetFirewallRule -Name 'DomainUpdate-WinRM-Setup-HTTPS' -DisplayName 'DomainUpdate WinRM 5986 (Einrichtung, alle Profile)' -Direction Inbound -Protocol TCP -LocalPort 5986 -RemoteAddress $ra -Profile Any -Action Allow | Out-Null; Say 'WinRM 5986 (HTTPS) erlaubt' 'OK' }
        if (-not $NoPing) { New-NetFirewallRule -Name 'DomainUpdate-Ping-Setup' -DisplayName 'DomainUpdate Ping (Einrichtung, alle Profile)' -Direction Inbound -Protocol ICMPv4 -IcmpType 8 -RemoteAddress $ra -Profile Any -Action Allow | Out-Null; Say 'Ping erlaubt (Erreichbarkeitsprüfung, Wake-on-LAN-Kontrolle)' 'OK' }
        # Standardregel für Öffentlich erlaubt nur das lokale Subnetz -> unsere Regel deckt den Server auch aus anderen Subnetzen ab
    }

    $doLatfp = switch ($LocalAdminRemote) { 'Ja' { $true } 'Nein' { $false } default { -not $inDomain } }
    if ($doLatfp) {
        Step 'Lokale Administratoren remote' {
            $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
            New-ItemProperty -Path $k -Name LocalAccountTokenFilterPolicy -Value 1 -PropertyType DWord -Force | Out-Null
            Say 'LocalAccountTokenFilterPolicy = 1 (lokale Admin-Konten erhalten remote volle Rechte)' 'OK'
        }
    }
    else { Say 'LocalAccountTokenFilterPolicy unverändert (Rechner ist in der Domäne bzw. abgewählt).' }

    if ($WakeOnLan) {
        Step 'Wake-on-LAN' {
            foreach ($a in @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.MediaType -eq '802.3' -or $_.PhysicalMediaType -like '*802.3*' })) {
                try { Set-NetAdapterPowerManagement -Name $a.Name -WakeOnMagicPacket Enabled -ErrorAction Stop; Say "$($a.Name): Wake on Magic Packet ein" 'OK' } catch { Say "$($a.Name): Energieverwaltung nicht setzbar ($($_.Exception.Message))" 'WARN' }
                foreach ($kw in '*WakeOnMagicPacket', '*WakeOnPattern') { try { Set-NetAdapterAdvancedProperty -Name $a.Name -RegistryKeyword $kw -RegistryValue 1 -ErrorAction Stop } catch { } }
                try { & powercfg.exe /deviceenablewake $a.InterfaceDescription 2>&1 | Out-Null } catch { }
            }
            New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name HiberbootEnabled -Value 0 -PropertyType DWord -Force | Out-Null
            Say 'Schnellstart ausgeschaltet (sonst klappt WoL aus dem ausgeschalteten Zustand oft nicht). Im BIOS/UEFI muss WoL ebenfalls an sein.' 'OK'
            $mac = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up' | ForEach-Object { "$($_.Name)=$($_.MacAddress)" })
            if ($mac) { Say "MAC-Adresse(n) für die MAC-Tabelle: $($mac -join ', ')" 'OK' }
        }
    }
}

# ------------------------------- Diagnose -------------------------------
Say '=== Diagnose ===' 'STEP'
$svc = Get-Service WinRM
Say ("WinRM-Dienst      : {0} / {1}" -f $svc.Status, $svc.StartType) $(if ($svc.Status -eq 'Running') { 'OK' } else { 'ERROR' })
try { Test-WSMan localhost -ErrorAction Stop | Out-Null; Say 'WinRM lokal       : antwortet' 'OK' } catch { Say 'WinRM lokal       : antwortet NICHT' 'ERROR' }
$l = Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue | ForEach-Object { ($_.Keys -join ' ') }
Say ("Listener          : {0}" -f $(if ($l) { $l -join ' | ' } else { 'keiner' })) $(if ($l) { 'OK' } else { 'ERROR' })
foreach ($p in @(Get-NetConnectionProfile)) { Say ("Netzwerkprofil    : {0} = {1}" -f $p.InterfaceAlias, $p.NetworkCategory) $(if ($p.NetworkCategory -eq 'Public') { 'WARN' } else { 'OK' }) }
$fw = @(Get-NetFirewallPortFilter -Protocol TCP -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in '5985', '5986' } | Get-NetFirewallRule | Where-Object { $_.Direction -eq 'Inbound' -and $_.Enabled -eq 'True' -and $_.Action -eq 'Allow' })
foreach ($r in $fw) { Say ("Firewall          : {0} | Profil {1} | von {2}" -f $r.DisplayName, $r.Profile, (($r | Get-NetFirewallAddressFilter).RemoteAddress -join ',')) }
if (-not $fw) { Say 'Firewall          : keine aktive Freigabe für 5985/5986' 'ERROR' }
$lat = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue).LocalAccountTokenFilterPolicy
Say ("Lokale Admins remote (LocalAccountTokenFilterPolicy): {0}" -f $(if ($lat -eq 1) { 'ja' } else { 'nein (nur Domänenkonten bzw. integrierter Administrator)' }))
Say ("Domäne            : {0}" -f $(if ($inDomain) { $cs.Domain } else { "nein (Arbeitsgruppe $($cs.Workgroup))" }))
foreach ($s in @($ServerIP | ForEach-Object { $_ -split '[,; ]+' } | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })) {
    $ok = Test-Connection -ComputerName $s -Count 1 -Quiet -ErrorAction SilentlyContinue
    Say ("Update-Server {0,-15}: {1}" -f $s, $(if ($ok) { 'per Ping erreichbar' } else { 'kein Ping (Route/Firewall prüfen)' })) $(if ($ok) { 'OK' } else { 'WARN' })
}
if ($script:sum.Count) { Say '=== Zusammenfassung ===' 'STEP'; foreach ($x in $script:sum) { Say ("{0,-30} {1}" -f $x.Schritt, $x.Ergebnis) $(if ($x.Ergebnis -eq 'OK') { 'OK' } else { 'ERROR' }) } }

$myIp = @($ips | ForEach-Object IPAddress)[0]
Write-Host ''
Write-Host '=== Auf dem Update-Server noch tun ===' -ForegroundColor Cyan
if ($inDomain) {
    Write-Host "Rechner in der GUI hinzufügen (Name $env:COMPUTERNAME oder IP $myIp) und 'Erreichbarkeit prüfen'."
    Write-Host 'Wird er nur per IP angesprochen oder klappt Kerberos nicht: Einrichtung\Fremdrechner-Zulassen.cmd auf dem Server ausführen.'
}
else {
    Write-Host "1. Auf dem Server Einrichtung\Fremdrechner-Zulassen.cmd ausführen: Rechner $myIp (bzw. $env:COMPUTERNAME) eintragen"
    Write-Host "   und Zugangsdaten eines LOKALEN Administrators angeben, z. B. $env:COMPUTERNAME\Administrator."
    Write-Host '   (trägt TrustedHosts ein, speichert die Zugangsdaten verschlüsselt und testet die Verbindung)'
    Write-Host "2. In der GUI 'Rechner hinzufügen …' mit genau diesem Namen bzw. dieser IP."
}
Say "Fertig. Protokoll: $log" 'OK'
