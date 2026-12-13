<#
    DomainUpdate - WinRM auf DIESEM Client aktivieren und/oder prüfen (am Client als Administrator ausführen)
    -Diagnose : nur prüfen und anzeigen
    -ServerIP : Port 5985 nur von diesen IPs erlauben (leer = alle)
#>
param([switch]$Diagnose, [string[]]$ServerIP)

function Show-Diag {
    Write-Host "`n=== Diagnose $env:COMPUTERNAME ===" -ForegroundColor Cyan
    $svc = Get-Service WinRM
    Write-Host ("WinRM-Dienst      : {0} / Starttyp {1}" -f $svc.Status, $svc.StartType)
    try { Test-WSMan localhost -ErrorAction Stop | Out-Null; Write-Host 'WinRM lokal       : antwortet' -ForegroundColor Green }
    catch { Write-Host 'WinRM lokal       : antwortet NICHT (Listener fehlt / Dienst aus)' -ForegroundColor Red }
    $l = Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue | ForEach-Object { ($_.Keys -join ' ') }
    Write-Host ("Listener          : {0}" -f ($(if ($l) { $l -join ' | ' } else { 'keiner' })))
    foreach ($p in Get-NetConnectionProfile) {
        $col = if ($p.NetworkCategory -eq 'DomainAuthenticated') { 'Green' } else { 'Yellow' }
        Write-Host ("Netzwerkprofil    : {0} = {1}" -f $p.InterfaceAlias, $p.NetworkCategory) -ForegroundColor $col
    }
    Write-Host 'Firewallregeln Port 5985 (eingehend, aktiv):'
    Get-NetFirewallPortFilter -Protocol TCP -ErrorAction SilentlyContinue | Where-Object LocalPort -eq '5985' | Get-NetFirewallRule |
        Where-Object { $_.Direction -eq 'Inbound' -and $_.Enabled -eq 'True' } | ForEach-Object {
            $ra = ($_ | Get-NetFirewallAddressFilter).RemoteAddress -join ','
            Write-Host ("  {0,-40} Profil {1,-22} Aktion {2,-6} von {3}" -f $_.DisplayName, $_.Profile, $_.Action, $ra)
        }
    $ip = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '169.254*' -and $_.IPAddress -ne '127.0.0.1' }).IPAddress -join ', '
    Write-Host "IPv4 dieses PCs   : $ip"
    Write-Host 'Hinweis: Steht das Netzwerkprofil nicht auf DomainAuthenticated, gelten die Regeln für "Öffentlich".' -ForegroundColor DarkGray
}

if (-not $Diagnose) {
    Write-Host 'Aktiviere WinRM ...' -ForegroundColor Cyan
    Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
    Set-Service WinRM -StartupType Automatic
    Start-Service WinRM
    $ra = if ($ServerIP) { @($ServerIP -split "[,; ]+" | Where-Object { $_ }) } else { "Any" }
    Remove-NetFirewallRule -Name 'DomainUpdate-WinRM-Local' -ErrorAction SilentlyContinue
    New-NetFirewallRule -Name 'DomainUpdate-WinRM-Local' -DisplayName 'DomainUpdate WinRM (HTTP-In, alle Profile)' -Direction Inbound `
        -Protocol TCP -LocalPort 5985 -RemoteAddress $ra -Profile Any -Action Allow | Out-Null
    Write-Host "Firewall: Port 5985 erlaubt von $($ra -join ',') (alle Netzwerkprofile)." -ForegroundColor Green
}
Show-Diag
