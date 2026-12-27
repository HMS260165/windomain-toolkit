<#
.SYNOPSIS
    Erzeugt aus dem WinDomain Toolkit das Paket "Lokal-Update-Tool" (Einzelplatz ohne Domäne).
.DESCRIPTION
    Eine Codebasis, zwei Ausgaben: Fehlerbehebungen werden nur im WinDomain Toolkit gemacht, dieses Skript
    baut daraus den Ordner für das Repository lokal-update-tool. Es
      - kopiert Modul, Oberfläche, Start-DomainUpdate.ps1, LICENSE und Tools\Build-SBOM.ps1,
      - trennt alle Daten von einer parallel installierten Domänen-Version (C:\ProgramData\LokalUpdate,
        C:\LokalUpdate\Reports, geplante Aufgaben LokalUpdate-* unter \LokalUpdate\),
      - schreibt DomainUpdate\Edition.psd1 (Edition = 'Lokal', eigene Versionsnummer),
      - setzt Einzelplatz-Standards in der Vorlage der Konfiguration (kein Server-Cache, keine Ringe),
      - legt die Lokal-CMD-Startdateien und das README aus Tools\Lokal\ dazu,
      - vermerkt den Quell-Commit in LOKAL-BUILD.txt.
    Die eigene Konfiguration (DomainUpdate.config.psd1), Cache und Berichte werden nie mitkopiert.
.EXAMPLE
    .\Tools\Build-LokalUpdate.ps1 -OutDir C:\Temp\lokal-update-tool -Version 1.0.0 -Commit (git rev-parse HEAD)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutDir,
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [string]$Root,
    [string]$Commit = '',
    [switch]$Clean
)
$ErrorActionPreference = 'Stop'
if (-not $Root) { $Root = Split-Path -Parent $PSScriptRoot }
$Root = (Resolve-Path -LiteralPath $Root).Path
$src = Join-Path $Root 'Tools/Lokal'
if (-not (Test-Path -LiteralPath (Join-Path $Root 'DomainUpdate/DomainUpdate.psd1'))) { throw "Kein WinDomain Toolkit unter $Root." }
if (-not (Test-Path -LiteralPath $src)) { throw "Vorlagen fehlen: $src" }
if ((Test-Path -LiteralPath $OutDir) -and @(Get-ChildItem -LiteralPath $OutDir -Force | Where-Object Name -ne '.git').Count) {
    if (-not $Clean) { throw "$OutDir ist nicht leer. Mit -Clean wird der Inhalt (außer .git) ersetzt." }
    Get-ChildItem -LiteralPath $OutDir -Force | Where-Object Name -ne '.git' | Remove-Item -Recurse -Force
}
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$OutDir = (Resolve-Path -LiteralPath $OutDir).Path
$base = [string](Import-PowerShellDataFile (Join-Path $Root 'DomainUpdate/DomainUpdate.psd1')).ModuleVersion

# ---------------------------------------------------------------- 1. Dateien kopieren
function Copy-Item2([string]$From, [string]$To) {
    $d = Split-Path -Parent $To; if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    Copy-Item -LiteralPath $From -Destination $To -Force
}
foreach ($f in 'Show-DomainUpdateGui.ps1', 'Start-DomainUpdate.ps1', 'LICENSE', 'Tools/Build-SBOM.ps1', 'Tools/Verknuepfungen.ps1', 'Tool-Aktualisieren.cmd', 'Icons/Lokal-Update-Tool.ico', '.gitattributes', '.gitignore') { Copy-Item2 (Join-Path $Root $f) (Join-Path $OutDir $f) }
$modSrc = Join-Path $Root 'DomainUpdate'
$skip = '^(Config[\\/](DomainUpdate\.config\.psd1|Approvals\.json|migration\.json|(Eigene|Windows)Skripte\.json|Backup[\\/]|Credentials[\\/])|Cache[\\/]|Reports[\\/]|Logs?[\\/]|Edition\.psd1$)'
foreach ($f in Get-ChildItem -LiteralPath $modSrc -Recurse -File) {
    $rel = $f.FullName.Substring($modSrc.Length + 1)
    if ($rel -match $skip -or $f.Name -like '*.bak') { continue }
    Copy-Item2 $f.FullName (Join-Path (Join-Path $OutDir 'DomainUpdate') $rel)
}
# Lokal-Vorlagen (CMDs, README) – ersetzen gleichnamige Dateien
foreach ($f in Get-ChildItem -LiteralPath $src -Recurse -File) { Copy-Item2 $f.FullName (Join-Path $OutDir $f.FullName.Substring($src.Length + 1)) }
# Startdateien aus dem Toolkit, die auf einem Einzelplatz unverändert passen (fragen "Enter = dieser Computer")
$reuse = 'Updates/Freigaben.cmd', 'Software/Software-Installieren.cmd', 'Software/Software-Deinstallieren.cmd',
         'Neustart/Neustart-Jetzt.cmd', 'Neustart/Neustart-Planen.cmd', 'Neustart/Neustart-Anzeigen.cmd'
foreach ($f in $reuse) { if (Test-Path -LiteralPath (Join-Path $Root $f)) { Copy-Item2 (Join-Path $Root $f) (Join-Path $OutDir $f) } }

# ---------------------------------------------------------------- 2. Texte anpassen (Daten von der Domänen-Version trennen)
$tasks = 'Worker|RebootRecurring|Reboot|PowerNow|Scheduled|Probe|WingetReset|Sicherheitsbericht|Dokumentation|Ring|Automatik|Setup|DCU|Treiber|Schattenkopie'
$rules = @(
    @{ From = 'C:\\ProgramData\\DomainUpdate'; To = 'C:\ProgramData\LokalUpdate' }
    @{ From = 'C:\\DomainUpdate\\'; To = 'C:\LokalUpdate\' }
    @{ From = "'\\DomainUpdate\\'"; To = "'\LokalUpdate\'" }
    @{ From = "DomainUpdate-($tasks)\b"; To = 'LokalUpdate-$1' }
    @{ From = 'https://github\.com/HMS260165/windomain-toolkit'; To = 'https://github.com/HMS260165/lokal-update-tool' }
    @{ From = 'pkg:github/hms260165/windomain-toolkit'; To = 'pkg:github/hms260165/lokal-update-tool' }
    @{ From = 'WinDomain-Toolkit-v'; To = 'Lokal-Update-Tool-v' }
    @{ From = 'windomain-toolkit-'; To = 'lokal-update-tool-' }
    @{ From = 'WinDomainToolkit\\'; To = 'LokalUpdateTool\' }
    @{ From = 'WinDomain Toolkit'; To = 'Lokal-Update-Tool'; CaseSensitive = $true }
)
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
$changed = 0
foreach ($f in Get-ChildItem -LiteralPath $OutDir -Recurse -File -Include *.ps1, *.psm1, *.psd1, *.cmd) {
    if ($f.FullName.StartsWith((Join-Path $OutDir '.git'))) { continue }
    $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
    $isCmd = $f.Extension -eq '.cmd'
    $hasBom = $bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF
    $text = if ($isCmd) { [System.Text.Encoding]::ASCII.GetString($bytes) } else { (New-Object System.Text.UTF8Encoding($false)).GetString($bytes, $(if ($hasBom) { 3 } else { 0 }), $bytes.Length - $(if ($hasBom) { 3 } else { 0 })) }
    $new = $text
    foreach ($r in $rules) { $new = if ($r.CaseSensitive) { $new -creplace [regex]::Escape($r.From), $r.To } else { $new -replace $r.From, $r.To } }
    if ($isCmd) { $new = $new -replace 'rem DomainUpdate - ', 'rem Lokal-Update-Tool - ' }
    if ($new -ne $text) {
        $changed++
        if ($isCmd) { [System.IO.File]::WriteAllBytes($f.FullName, [System.Text.Encoding]::ASCII.GetBytes($new)) }
        else { [System.IO.File]::WriteAllText($f.FullName, $new, $utf8Bom) }
    }
}

# ---------------------------------------------------------------- 3. Edition und Einzelplatz-Konfiguration
$ed = @"
@{
    # Erzeugt von Tools\Build-LokalUpdate.ps1 – macht aus dem Modul das Lokal-Update-Tool (Einzelplatz ohne Domäne).
    Edition     = 'Lokal'
    Name        = 'Lokal-Update-Tool'
    Version     = '$Version'
    BaseVersion = '$base'
    BaseCommit  = '$Commit'
    Description = 'Einzelplatz ohne Domäne: Windows Update (optional mit Treibern), Programme per winget, Reparatur von Windows Update, automatisches Update nach Zeitplan, Geräteprüfung, lokale Sicherheitsvorlagen, Kennwortrichtlinie, Benutzer und Drucker.'
}
"@
[System.IO.File]::WriteAllText((Join-Path $OutDir 'DomainUpdate/Edition.psd1'), ($ed -replace "`r?`n", "`r`n"), $utf8Bom)

$cfgFile = Join-Path $OutDir 'DomainUpdate/Config/DomainUpdate.config.default.psd1'
$cfg = [System.IO.File]::ReadAllText($cfgFile)
$cfg2 = [regex]::Replace($cfg, '(?s)(\n    Cache = @\{\s*\n\s*Enabled\s*=\s*)\$true', '$1$false')
$cfg2 = [regex]::Replace($cfg2, '(?s)(\n    Rings = @\{\s*\n\s*List = )@\(.*?\n        \)', '$1@()   # Einzelplatz: keine Update-Ringe (Zeitplan: Register-DULocalUpdateSchedule)')
if ($cfg2 -eq $cfg) { Write-Warning 'Konfigurationsvorlage unverändert – Muster für Cache/Ringe nicht gefunden.' }
[System.IO.File]::WriteAllText($cfgFile, $cfg2, $utf8Bom)
# Prüfen, ob die Vorlage noch gültig ist
$null = Import-PowerShellDataFile $cfgFile

# ---------------------------------------------------------------- 4. Herkunft und Prüfung
$info = @(
    "Lokal-Update-Tool $Version"
    "Erzeugt am $(Get-Date -Format 'yyyy-MM-dd HH:mm') mit Tools\Build-LokalUpdate.ps1"
    "Quelle: https://github.com/HMS260165/windomain-toolkit (Modul DomainUpdate $base)$(if ($Commit) { ", Commit $Commit" })"
    'Fehlerbehebungen bitte im WinDomain Toolkit machen und dieses Paket neu erzeugen.'
) -join "`r`n"
[System.IO.File]::WriteAllText((Join-Path $OutDir 'LOKAL-BUILD.txt'), $info + "`r`n", (New-Object System.Text.UTF8Encoding($false)))

$left = @(Get-ChildItem -LiteralPath $OutDir -Recurse -File -Include *.ps1, *.psm1, *.cmd | Where-Object { -not $_.FullName.StartsWith((Join-Path $OutDir '.git')) } |
    Select-String -Pattern 'C:\\ProgramData\\DomainUpdate\b|C:\\DomainUpdate\\|''\\DomainUpdate\\''' -SimpleMatch:$false)
if ($left) { $left | ForEach-Object { Write-Warning "Noch Domänen-Pfad: $($_.Path):$($_.LineNumber)" } }
[pscustomobject]@{ OutDir = $OutDir; Version = $Version; BaseVersion = $base; Commit = $Commit; ChangedFiles = $changed; Files = @(Get-ChildItem -LiteralPath $OutDir -Recurse -File | Where-Object { -not $_.FullName.StartsWith((Join-Path $OutDir '.git')) }).Count }
