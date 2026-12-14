<#
.SYNOPSIS
    Legt Verknüpfungen mit Symbol an: im Startmenü (alle Startdateien, nach Bereichen; dadurch auch in der Windows-Suche)
    und auf dem Desktop (nur die Oberfläche). CMD-Dateien selbst können kein Symbol tragen, Verknüpfungen schon.
.DESCRIPTION
    - Startmenü: %ProgramData%\Microsoft\Windows\Start Menu\Programs\<Produkt>\ (für alle Benutzer)
    - Desktop: Öffentlicher Desktop (für alle Benutzer), abschaltbar mit -NoDesktop
    - Wiederholbar: eigene Verknüpfungen werden aktualisiert, fremde mit gleichem Namen nie überschrieben,
      eigene Verknüpfungen auf nicht mehr vorhandene Startdateien werden entfernt.
    - -Remove entfernt nur die eigenen Verknüpfungen (Ziel liegt in diesem Ordner).
.EXAMPLE
    .\Tools\Verknuepfungen.ps1 -WhatIf
.EXAMPLE
    .\Tools\Verknuepfungen.ps1 -Remove
#>
[CmdletBinding(SupportsShouldProcess)]
param([switch]$NoDesktop, [switch]$Remove)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$product = 'WinDomain Toolkit'; $ico = Join-Path $root 'Icons\WinDomain-Toolkit.ico'; $gui = @(@{ Cmd = 'Start-GUI.cmd'; Name = 'WinDomain Toolkit' }, @{ Cmd = 'Start-GUI-Lokal.cmd'; Name = 'WinDomain Toolkit (nur dieser Computer)' })
$ed = Join-Path $root 'DomainUpdate\Edition.psd1'
if (Test-Path -LiteralPath $ed) {
    $e = Import-PowerShellDataFile $ed
    if ($e.Edition -eq 'Lokal') { $product = [string]$e.Name; $ico = Join-Path $root 'Icons\Lokal-Update-Tool.ico'; $gui = @(@{ Cmd = 'Lokal-Update-Tool.cmd'; Name = $product }) }
}
if (-not (Test-Path -LiteralPath $ico)) { $ico = "$env:SystemRoot\System32\shell32.dll,238" } else { $ico = "$ico,0" }
$startDir = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\$product"
$desk = [Environment]::GetFolderPath('CommonDesktopDirectory')
$sh = New-Object -ComObject WScript.Shell
$mark = "$product - Verknüpfung (Tools\Verknuepfungen.ps1)"

function Test-Ours([string]$Lnk) {
    # eigene Verknüpfung = Ziel liegt in diesem Programmordner
    try { $t = $sh.CreateShortcut($Lnk).TargetPath; return ($t -and $t.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) } catch { return $false }
}
function ConvertTo-Title([string]$BaseName) { ($BaseName -replace '-', ' ') -replace '\s+', ' ' }
function Set-Link([string]$Lnk, [string]$Target, [string]$Desc, [int]$Style = 1) {
    if ((Test-Path -LiteralPath $Lnk) -and -not (Test-Ours $Lnk)) { Write-Host "Übersprungen (fremde Verknüpfung gleichen Namens): $Lnk" -ForegroundColor Yellow; return }
    $neu = -not (Test-Path -LiteralPath $Lnk)
    if (-not $PSCmdlet.ShouldProcess($Lnk, $(if ($neu) { 'Verknüpfung anlegen' } else { 'Verknüpfung aktualisieren' }))) { return }
    $d = Split-Path -Parent $Lnk; if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    $s = $sh.CreateShortcut($Lnk)
    $s.TargetPath = $Target; $s.WorkingDirectory = Split-Path -Parent $Target; $s.IconLocation = $ico; $s.WindowStyle = $Style
    $s.Description = $(if ($Desc) { $Desc } else { $mark }); $s.Save()
    Write-Host "$(if ($neu) { 'Angelegt' } else { 'Aktualisiert' }): $Lnk" -ForegroundColor Green
}

if ($Remove) {
    $all = @()
    if (Test-Path -LiteralPath $startDir) { $all += @(Get-ChildItem -LiteralPath $startDir -Recurse -Filter *.lnk) }
    foreach ($g in $gui) { $p = Join-Path $desk "$($g.Name).lnk"; if (Test-Path -LiteralPath $p) { $all += Get-Item -LiteralPath $p } }
    foreach ($f in $all) { if ((Test-Ours $f.FullName) -and $PSCmdlet.ShouldProcess($f.FullName, 'Verknüpfung entfernen')) { Remove-Item -LiteralPath $f.FullName -Force; Write-Host "Entfernt: $($f.FullName)" } }
    if ((Test-Path -LiteralPath $startDir) -and -not @(Get-ChildItem -LiteralPath $startDir -Recurse -File).Count -and $PSCmdlet.ShouldProcess($startDir, 'Leeren Startmenü-Ordner entfernen')) { Remove-Item -LiteralPath $startDir -Recurse -Force }
    return
}

# 1. Oberfläche: Startmenü (oberste Ebene) + Desktop, Fenster der Startdatei minimiert
foreach ($g in $gui) {
    $t = Join-Path $root $g.Cmd; if (-not (Test-Path -LiteralPath $t)) { continue }
    Set-Link (Join-Path $startDir "$($g.Name).lnk") $t "$product - Oberfläche" 7
    if (-not $NoDesktop) { Set-Link (Join-Path $desk "$($g.Name).lnk") $t "$product - Oberfläche" 7 }
}
# 2. alle übrigen Startdateien nach Bereich (Unterordner), Name mit Produkt, damit die Windows-Suche sie findet
$wanted = @{}
foreach ($c in Get-ChildItem -LiteralPath $root -Recurse -Filter *.cmd | Where-Object { $_.DirectoryName -ne $root -and $_.FullName -notmatch '\\Tools\\Lokal\\' -and $_.Name -ne 'Verknuepfungen-Anlegen.cmd' }) {
    $area = ConvertTo-Title (Split-Path -Leaf $c.DirectoryName)
    $lnk = Join-Path (Join-Path $startDir $area) "$(ConvertTo-Title $c.BaseName) ($product).lnk"
    $wanted[$lnk.ToLower()] = $true
    $desc = ''; try { $desc = ((Get-Content -LiteralPath $c.FullName -TotalCount 3) | Where-Object { $_ -match '^rem ' } | Select-Object -First 1) -replace '^rem\s+', '' } catch { }
    if ($desc.Length -gt 250) { $desc = $desc.Substring(0, 250) }
    Set-Link $lnk $c.FullName $desc 1
}
# 3. eigene Verknüpfungen auf nicht mehr vorhandene Startdateien aufräumen
if (Test-Path -LiteralPath $startDir) {
    foreach ($f in @(Get-ChildItem -LiteralPath $startDir -Recurse -Filter *.lnk)) {
        if ($f.DirectoryName -eq $startDir -or $wanted.ContainsKey($f.FullName.ToLower())) { continue }
        $t = $sh.CreateShortcut($f.FullName).TargetPath
        if ((Test-Ours $f.FullName) -and -not (Test-Path -LiteralPath $t) -and $PSCmdlet.ShouldProcess($f.FullName, 'Veraltete Verknüpfung entfernen')) { Remove-Item -LiteralPath $f.FullName -Force; Write-Host "Entfernt (Startdatei fehlt): $($f.FullName)" }
    }
}
Write-Host ''
Write-Host "Startmenü: $startDir" -ForegroundColor Cyan
Write-Host 'Tipp: Windows-Taste drücken und z. B. "Update" oder den Produktnamen tippen.' -ForegroundColor Cyan
