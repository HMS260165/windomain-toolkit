<#
    Beispiel-Startskript für den Update-Server (manuell oder als geplanter Task).

    Pilot-Scan:   .\Start-DomainUpdate.ps1 -SearchBase 'OU=Pilot,OU=Clients,DC=firma,DC=local' -ScanOnly
    Installation: .\Start-DomainUpdate.ps1 -SearchBase 'OU=Pilot,OU=Clients,DC=firma,DC=local'
    Einzel-PCs:   .\Start-DomainUpdate.ps1 -ComputerName PC001,PC002 -RebootMode None
    Standalone:   .\Start-DomainUpdate.ps1 -Local            (dieser Computer, als Administrator)
    mit Treibern: .\Start-DomainUpdate.ps1 -Local -IncludeDrivers   (zusätzlich Treiber aus Windows Update)
    Ring:         .\Start-DomainUpdate.ps1 -Ring Pilot        (Ring aus der Konfiguration, Rings.List)
    Doku:         .\Start-DomainUpdate.ps1 -Documentation      (Doku erzeugen und mailen; -DocDay 1 = nur am 1. des Monats)
#>
[CmdletBinding()]
param(
    [string]$ConfigPath,
    [string[]]$ComputerName,
    [string]$SearchBase,
    [switch]$Local,
    [switch]$ScanOnly,
    [switch]$IncludeDrivers,
    [switch]$SkipWinget,
    [string]$RebootAt,
    [ValidateSet('None', 'IfRequired', 'Force')][string]$RebootMode,
    [string]$Ring,
    [switch]$Documentation,
    [int]$DocDay = 0,
    [string]$DocFormat = 'Html,Pdf',
    [string]$DocMailTo,
    [switch]$DocNoNetworkScan,
    [switch]$DocNoSystems
)

# Skriptordner robust ermitteln ($PSScriptRoot ist in manchen Startarten leer)
$scriptFile = if ($PSCommandPath) { $PSCommandPath } else { $MyInvocation.MyCommand.Path }
$scriptDir  = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $scriptFile }
if (-not $ConfigPath) { $ConfigPath = Join-Path $scriptDir 'DomainUpdate\Config\DomainUpdate.config.psd1' }

Import-Module (Join-Path $scriptDir 'DomainUpdate\DomainUpdate.psd1') -Force
# Bestehende Installation übernehmen (einmalig je Version, mit Sicherung; ändert keine Einstellungen)
$script:migSteps = @(try { Invoke-DUMigration } catch { "[WARN] Migration: $($_.Exception.Message)" })

if ($Documentation) {
    # Zeitgesteuerte Dokumentation (geplanter Task "DomainUpdate-Dokumentation")
    $dp = @{ ConfigPath = $ConfigPath; OnlyOnDay = $DocDay; Format = @($DocFormat -split '\s*,\s*' | Where-Object { $_ }); NoNetworkScan = $DocNoNetworkScan; NoSystems = $DocNoSystems }
    if ($DocMailTo) { $dp.MailTo = @($DocMailTo -split '\s*,\s*' | Where-Object { $_ }) }
    Invoke-DUDocumentationRun @dp
    return
}
if ($Ring) {
    # Update-Ring aus der Konfiguration (geplanter Task "DomainUpdate-Ring-<Name>")
    Invoke-DURing -Name $Ring -ConfigPath $ConfigPath -ScanOnly:$ScanOnly
    return
}
$p = @{ ConfigPath = $ConfigPath; ScanOnly = $ScanOnly; Local = $Local; Confirm = $false }
if ($ComputerName) { $p.ComputerName = $ComputerName }
if ($SearchBase)   { $p.SearchBase   = $SearchBase }
if ($RebootMode)   { $p.RebootMode   = $RebootMode }
if ($IncludeDrivers) { $p.IncludeDrivers = $true }
if ($SkipWinget)   { $p.SkipWinget   = $true }
if ($RebootAt)     { $p.RebootAt     = $RebootAt }

Invoke-DomainUpdate @p
