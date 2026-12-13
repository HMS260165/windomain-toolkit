<#
    DomainUpdate - WinRM per GPO für eine OU aktivieren (Konsolenvariante, dieselbe Funktion wie in der GUI)
    Aufruf: WinRM-GPO-Erstellen.cmd  oder
            .\Enable-DUWinRM-GPO.ps1 -TargetOU 'OU=Clients,DC=firma,DC=local' -ManagementIP 192.168.1.10
#>
[CmdletBinding()]
param([string]$TargetOU, [string[]]$ManagementIP)
$ErrorActionPreference = 'Stop'
$root = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
Import-Module (Join-Path $root '..\DomainUpdate\DomainUpdate.psd1') -Force

if (-not $TargetOU) {
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        Write-Host 'Vorhandene OUs:' -ForegroundColor Cyan
        Get-ADOrganizationalUnit -Filter * | Sort-Object DistinguishedName | ForEach-Object { Write-Host "  $($_.DistinguishedName)" }
    } catch { }
    $TargetOU = Read-Host 'Distinguished Name der Client-OU'
}
if (-not $ManagementIP) {
    $def = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '169.254*' -and $_.IPAddress -ne '127.0.0.1' } | ForEach-Object IPAddress)
    $in = Read-Host "IP-Adresse(n) des Update-Servers, kommagetrennt [Enter = $($def -join ',')]"
    $ManagementIP = if ($in) { $in -split '[,; ]+' | Where-Object { $_ } } else { $def }
}
Enable-DUWinRMGpo -TargetOU $TargetOU -ManagementIP $ManagementIP -Confirm:$false
