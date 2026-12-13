<#
.SYNOPSIS
    Erzeugt eine SBOM (Software-Stückliste) im Format CycloneDX 1.6 JSON nach EU Cyber Resilience Act
    (Anhang I Teil II Nr. 1) und BSI TR-03183-2: Ersteller, Zeitstempel, alle Dateien des Pakets mit SHA-512,
    externe Abhängigkeiten (Windows-Komponenten, optionale Werkzeuge) und genutzte Online-Datenquellen.
.PARAMETER ZipPath  Das ausgelieferte ZIP (Hash SHA-512 der auslieferbaren Form). Optional.
.EXAMPLE
    .\Build-SBOM.ps1 -ZipPath ..\WinDomain-Toolkit-v5.0.1.zip -OutFile ..\windomain-toolkit-5.0.1.cdx.json
#>
[CmdletBinding()]
param([string]$Root, [string]$ZipPath, [string]$OutFile, [string]$Version)

if (-not $Root) { $Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path) }
$Root = (Resolve-Path $Root).Path
$man = Import-PowerShellDataFile (Join-Path $Root 'DomainUpdate\DomainUpdate.psd1')
if (-not $Version) { $Version = [string]$man.ModuleVersion }
if (-not $OutFile) { $OutFile = Join-Path $Root "sbom\windomain-toolkit-$Version.cdx.json" }
$pd = $man.PrivateData.PSData
$repo = [string]$pd.ProjectUri
$vendor = [ordered]@{ name = [string]$man.CompanyName; url = @([string]$pd.Website, $repo); contact = @([ordered]@{ name = [string]$man.CompanyName; email = [string]$pd.Contact }) }
$mit = @([ordered]@{ license = [ordered]@{ id = 'MIT'; acknowledgement = 'concluded' } }, [ordered]@{ license = [ordered]@{ id = 'MIT'; acknowledgement = 'declared' } })

function Get-Sha([string]$Path, [string]$Alg) { (Get-FileHash -LiteralPath $Path -Algorithm $Alg).Hash.ToLower() }
function Props([string]$File, [string]$Exe, [string]$Arc, [string]$Str) {
    @([ordered]@{ name = 'bsi:component:filename'; value = $File }, [ordered]@{ name = 'bsi:component:executable'; value = $Exe },
      [ordered]@{ name = 'bsi:component:archive'; value = $Arc }, [ordered]@{ name = 'bsi:component:structured'; value = $Str })
}

$appRef = "pkg:github/HMS260165/windomain-toolkit@$Version"
$zipName = "WinDomain-Toolkit-v$Version.zip"
$app = [ordered]@{
    type = 'application'; 'bom-ref' = $appRef; supplier = $vendor; manufacturer = $vendor; authors = @([ordered]@{ name = [string]$man.Author; email = [string]$pd.Contact })
    name = 'WinDomain Toolkit'; version = $Version; description = [string]$man.Description
    licenses = $mit; copyright = [string]$man.Copyright; purl = $appRef
    externalReferences = @(
        [ordered]@{ type = 'vcs'; url = $repo },
        [ordered]@{ type = 'source-distribution'; url = "$repo/archive/refs/tags/v$Version.zip" },
        [ordered]@{ type = 'website'; url = [string]$pd.Website },
        [ordered]@{ type = 'issue-tracker'; url = "$repo/issues" })
    properties = @(Props $zipName 'executable' 'archive' 'structured')
}
if ($ZipPath -and (Test-Path $ZipPath)) {
    $app.hashes = @([ordered]@{ alg = 'SHA-512'; content = (Get-Sha $ZipPath SHA512) }, [ordered]@{ alg = 'SHA-256'; content = (Get-Sha $ZipPath SHA256) })
    $app.externalReferences += [ordered]@{ type = 'distribution'; url = "$repo/releases/download/v$Version/$zipName"; hashes = $app.hashes }
}

# --- eigene Dateien (first party) -----------------------------------------------
$files = @(Get-ChildItem -LiteralPath $Root -Recurse -File -Force | Where-Object {
    $r = $_.FullName.Substring($Root.Length + 1) -replace '\\', '/'
    $r -notmatch '^(\.git/|sbom/|DomainUpdate/Cache/|DomainUpdate/Config/(Backup|Credentials)/)' -and $r -ne 'DomainUpdate/Config/DomainUpdate.config.psd1' -and $r -ne 'DomainUpdate/Config/migration.json' })
$fileComps = @(); $fileRefs = @()
foreach ($f in ($files | Sort-Object FullName)) {
    $rel = $f.FullName.Substring($Root.Length + 1) -replace '\\', '/'
    $ext = $f.Extension.ToLower()
    $exe = if ($ext -in '.ps1', '.psm1', '.cmd', '.bat') { 'executable' } else { 'non-executable' }
    $str = if ($ext -in '.psd1', '.json', '.xml') { 'structured' } else { 'unstructured' }
    $ref = "file:$rel"; $fileRefs += $ref
    $fileComps += [ordered]@{ type = 'file'; 'bom-ref' = $ref; manufacturer = $vendor; name = $rel; version = $Version; licenses = $mit
        hashes = @([ordered]@{ alg = 'SHA-512'; content = (Get-Sha $f.FullName SHA512) }); properties = @(Props $f.Name $exe 'no archive' $str) }
}

# --- externe Abhängigkeiten (nicht im Paket enthalten) -----------------------------
$ms = [ordered]@{ name = 'Microsoft Corporation'; url = @('https://www.microsoft.com') }
$dep = @(
    @{ r = 'ext:windows-powershell'; t = 'platform'; n = 'Windows PowerShell'; v = '5.1'; s = 'required'; m = $ms; d = 'Laufzeitumgebung (Windows 11 / Windows Server 2025)' },
    @{ r = 'ext:dotnet-framework-wpf'; t = 'framework'; n = '.NET Framework (WPF, PresentationFramework)'; v = '4.8'; s = 'required'; m = $ms; d = 'Grafische Oberfläche' },
    @{ r = 'ext:windows-update-agent'; t = 'library'; n = 'Windows Update Agent API (COM Microsoft.Update.Session)'; v = 'Windows 11 / Server 2025'; s = 'required'; m = $ms; d = 'Suche, Download, Installation von Windows-Updates' },
    @{ r = 'ext:winrm'; t = 'platform'; n = 'Windows Remote Management (WinRM / PowerShell Remoting)'; v = 'Windows 11 / Server 2025'; s = 'required'; m = $ms; d = 'Ausführung auf Zielrechnern' },
    @{ r = 'ext:task-scheduler'; t = 'library'; n = 'Windows Task Scheduler (ScheduledTasks)'; v = 'Windows 11 / Server 2025'; s = 'required'; m = $ms; d = 'Worker als SYSTEM-Aufgabe' },
    @{ r = 'ext:bits'; t = 'library'; n = 'Background Intelligent Transfer Service (BitsTransfer)'; v = 'Windows 11 / Server 2025'; s = 'optional'; m = $ms; d = 'Server-Cache-Downloads' },
    @{ r = 'ext:winget'; t = 'application'; n = 'Windows Package Manager (winget, Microsoft.DesktopAppInstaller)'; v = '1.x'; s = 'optional'; m = $ms; d = 'Third-Party-Updates' },
    @{ r = 'ext:rsat-ad'; t = 'library'; n = 'RSAT: Active Directory PowerShell module (ActiveDirectory)'; v = 'Windows 11 / Server 2025'; s = 'optional'; m = $ms; d = 'Benutzer, Gruppen, LAPS, AD-Hygiene' },
    @{ r = 'ext:rsat-gp'; t = 'library'; n = 'RSAT: Group Policy Management (GroupPolicy)'; v = 'Windows 11 / Server 2025'; s = 'optional'; m = $ms; d = 'GPO-Verwaltung, Sicherheitsvorlagen' },
    @{ r = 'ext:rsat-dhcp'; t = 'library'; n = 'RSAT: DHCP Server tools (DhcpServer, netsh dhcp)'; v = 'Windows 11 / Server 2025'; s = 'optional'; m = $ms; d = 'MAC-Tabelle aus DHCP' },
    @{ r = 'ext:laps'; t = 'library'; n = 'Windows LAPS (LAPS module)'; v = 'Windows 11 24H2 / Server 2025'; s = 'optional'; m = $ms; d = 'Lokale Administratorkennwörter' },
    @{ r = 'ext:windows-server-backup'; t = 'library'; n = 'Windows Server Backup (WindowsServerBackup)'; v = 'Windows Server 2025'; s = 'optional'; m = $ms; d = 'Prüfung der Datensicherung' },
    @{ r = 'ext:chocolatey'; t = 'application'; n = 'Chocolatey'; v = 'any'; s = 'optional'; m = [ordered]@{ name = 'Chocolatey Software, Inc.'; url = @('https://chocolatey.org') }; d = 'Optionale Paketquelle' },
    @{ r = 'ext:dell-command-update'; t = 'application'; n = 'Dell Command | Update (dcu-cli)'; v = 'any'; s = 'optional'; m = [ordered]@{ name = 'Dell Inc.'; url = @('https://www.dell.com') }; d = 'Treiber/BIOS auf Dell-Geräten' }
)
$extComps = foreach ($x in $dep) {
    [ordered]@{ type = $x.t; 'bom-ref' = $x.r; manufacturer = $x.m; name = $x.n; version = $x.v; scope = $x.s; description = "$($x.d) – nicht im Paket enthalten, wird vom Betriebssystem bzw. separat bereitgestellt." }
}

# --- genutzte Online-Dienste / Datenquellen --------------------------------------
$svc = @(
    [ordered]@{ 'bom-ref' = 'svc:cisa-kev'; provider = [ordered]@{ name = 'CISA'; url = @('https://www.cisa.gov') }; name = 'Known Exploited Vulnerabilities Catalog'; endpoints = @('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'); authenticated = $false; 'x-trust-boundary' = $true; data = @([ordered]@{ flow = 'inbound'; classification = 'public' }) },
    [ordered]@{ 'bom-ref' = 'svc:first-epss'; provider = [ordered]@{ name = 'FIRST.org'; url = @('https://www.first.org') }; name = 'EPSS API'; endpoints = @('https://api.first.org/data/v1/epss'); authenticated = $false; 'x-trust-boundary' = $true; data = @([ordered]@{ flow = 'outbound'; classification = 'public (CVE-IDs)' }, [ordered]@{ flow = 'inbound'; classification = 'public' }) },
    [ordered]@{ 'bom-ref' = 'svc:ieee-oui'; provider = [ordered]@{ name = 'IEEE Registration Authority'; url = @('https://standards.ieee.org') }; name = 'OUI list'; endpoints = @('https://standards-oui.ieee.org/oui/oui.csv'); authenticated = $false; 'x-trust-boundary' = $true; data = @([ordered]@{ flow = 'inbound'; classification = 'public' }) },
    [ordered]@{ 'bom-ref' = 'svc:microsoft-update'; provider = $ms; name = 'Microsoft Update / Windows Update'; endpoints = @('https://update.microsoft.com'); authenticated = $false; 'x-trust-boundary' = $true; data = @([ordered]@{ flow = 'inbound'; classification = 'public' }) },
    [ordered]@{ 'bom-ref' = 'svc:winget-source'; provider = $ms; name = 'winget community repository'; endpoints = @('https://cdn.winget.microsoft.com/cache'); authenticated = $false; 'x-trust-boundary' = $true; data = @([ordered]@{ flow = 'inbound'; classification = 'public' }) }
)

$bom = [ordered]@{
    bomFormat = 'CycloneDX'; specVersion = '1.6'; serialNumber = "urn:uuid:$([guid]::NewGuid())"; version = 1
    metadata = [ordered]@{
        timestamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        lifecycles = @([ordered]@{ phase = 'build' })
        tools = [ordered]@{ components = @([ordered]@{ type = 'application'; name = 'Build-SBOM.ps1 (WinDomain Toolkit)'; version = $Version }) }
        manufacturer = $vendor; supplier = $vendor
        authors = @([ordered]@{ name = [string]$man.CompanyName; email = [string]$pd.Contact })
        component = $app; licenses = @([ordered]@{ license = [ordered]@{ id = 'CC0-1.0' } })
    }
    components = @($fileComps) + @($extComps)
    services = $svc
    dependencies = @([ordered]@{ ref = $appRef; dependsOn = @($fileRefs) + @($dep | ForEach-Object { $_.r }) + @($svc | ForEach-Object { $_.'bom-ref' }) }) +
                   @($fileRefs | ForEach-Object { [ordered]@{ ref = $_; dependsOn = @() } }) +
                   @($dep | ForEach-Object { [ordered]@{ ref = $_.r; dependsOn = @() } })
    compositions = @(
        [ordered]@{ aggregate = 'complete'; assemblies = @($fileRefs); dependencies = @($appRef) },
        [ordered]@{ aggregate = 'unknown'; assemblies = @($dep | ForEach-Object { $_.r }) })
}
New-Item -ItemType Directory -Path (Split-Path -Parent $OutFile) -Force | Out-Null
[IO.File]::WriteAllText($OutFile, ($bom | ConvertTo-Json -Depth 30), (New-Object System.Text.UTF8Encoding($false)))
Write-Host "SBOM geschrieben: $OutFile ($($fileComps.Count) Dateien, $($dep.Count) externe Abhängigkeiten, $($svc.Count) Dienste)"
