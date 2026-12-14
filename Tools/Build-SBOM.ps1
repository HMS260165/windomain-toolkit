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
$man = Import-PowerShellDataFile (Join-Path $Root 'DomainUpdate/DomainUpdate.psd1')
# Einzelplatz-Ausgabe (Lokal-Update-Tool) hat eine eigene Versionsnummer in DomainUpdate\Edition.psd1
$edFile = Join-Path $Root 'DomainUpdate/Edition.psd1'; $ed = $null
if (Test-Path -LiteralPath $edFile) { $ed = Import-PowerShellDataFile $edFile }
if (-not $Version) { $Version = if ($ed -and $ed.Version) { [string]$ed.Version } else { [string]$man.ModuleVersion } }
if (-not $OutFile) { $OutFile = Join-Path $Root "sbom/windomain-toolkit-$Version.cdx.json" }
$pd = $man.PrivateData.PSData
$repo = [string]$pd.ProjectUri
$vendor = [ordered]@{ name = [string]$man.CompanyName; url = @([string]$pd.Website, $repo); contact = @([ordered]@{ name = [string]$man.CompanyName; email = [string]$pd.Contact }) }
$mit = @([ordered]@{ license = [ordered]@{ id = 'MIT'; acknowledgement = 'concluded' } }, [ordered]@{ license = [ordered]@{ id = 'MIT'; acknowledgement = 'declared' } })

function Get-Sha([string]$Path, [string]$Alg) { (Get-FileHash -LiteralPath $Path -Algorithm $Alg).Hash.ToLower() }
function Props([string]$File, [string]$Exe, [string]$Arc, [string]$Str) {
    @([ordered]@{ name = 'bsi:component:filename'; value = $File }, [ordered]@{ name = 'bsi:component:executable'; value = $Exe },
      [ordered]@{ name = 'bsi:component:archive'; value = $Arc }, [ordered]@{ name = 'bsi:component:structured'; value = $Str })
}

$purlBase = "pkg:github/hms260165/windomain-toolkit@v$Version"
$appRef = $purlBase
$zipName = "WinDomain-Toolkit-v$Version.zip"
$app = [ordered]@{
    type = 'application'; 'bom-ref' = $appRef; supplier = $vendor; manufacturer = $vendor; authors = @([ordered]@{ name = [string]$man.Author; email = [string]$pd.Contact })
    name = 'WinDomain Toolkit'; version = $Version; description = $(if ($ed -and $ed.Description) { [string]$ed.Description } else { [string]$man.Description })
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
    $sub = (($rel -split '/') | ForEach-Object { [uri]::EscapeDataString($_) }) -join '/'
    $fileComps += [ordered]@{ type = 'file'; 'bom-ref' = $ref; manufacturer = $vendor; name = $rel; version = $Version; licenses = $mit; purl = "$purlBase#$sub"
        hashes = @([ordered]@{ alg = 'SHA-512'; content = (Get-Sha $f.FullName SHA512) }); properties = @(Props $f.Name $exe 'no archive' $str) }
}

# --- externe Abhängigkeiten (nicht im Paket enthalten) -----------------------------
$ms = [ordered]@{ name = 'Microsoft Corporation'; url = @('https://www.microsoft.com') }
# Nur die benötigte Plattform (wird nicht mitgeliefert, Bestandteil von Windows). Optionale Fremdwerkzeuge
# (winget-Quellen, Chocolatey, Dell Command | Update) sind nicht Teil des Lieferumfangs und stehen in der README.
$msLic = @([ordered]@{ license = [ordered]@{ name = 'Microsoft Software License Terms (proprietary)'; acknowledgement = 'concluded' } })
$osNote = 'Enthält die genutzten Bestandteile Windows Update Agent API, WinRM/PowerShell Remoting, Aufgabenplanung, BITS, Windows LAPS, App Installer (winget) und optional RSAT bzw. Windows Server-Sicherung.'
$dep = @(
    @{ r = 'cpe:2.3:o:microsoft:windows_11_24h2:-:*:*:*:*:*:x64:*'; t = 'operating-system'; n = 'Microsoft Windows 11'; v = '24H2'; f = 'Windows 11 24H2'; d = "Unterstütztes Betriebssystem (Arbeitsplätze). $osNote" },
    @{ r = 'cpe:2.3:o:microsoft:windows_server_2025:-:*:*:*:*:*:*:*'; t = 'operating-system'; n = 'Microsoft Windows Server 2025'; v = '2025'; f = 'Windows Server 2025'; d = "Unterstütztes Betriebssystem (Server). $osNote" },
    @{ r = 'cpe:2.3:a:microsoft:powershell:5.1:*:*:*:*:*:*:*'; t = 'platform'; n = 'Windows PowerShell'; v = '5.1'; f = 'powershell.exe'; d = 'Laufzeitumgebung, Bestandteil von Windows.' },
    @{ r = 'cpe:2.3:a:microsoft:.net_framework:4.8.1:*:*:*:*:*:*:*'; t = 'framework'; n = 'Microsoft .NET Framework'; v = '4.8.1'; f = 'PresentationFramework.dll'; d = 'WPF für die grafische Oberfläche, Bestandteil von Windows.' }
)
$extComps = foreach ($x in $dep) {
    [ordered]@{ type = $x.t; 'bom-ref' = $x.r; supplier = $ms; manufacturer = $ms; name = $x.n; version = $x.v; scope = 'excluded'; cpe = $x.r; licenses = $msLic
        description = "$($x.d) Nicht im Lieferumfang: Prüfsumme entfällt, Bezug und Aktualisierung über Windows Update."
        properties = @(Props $x.f 'executable' 'no archive' 'unstructured') }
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
        [ordered]@{ aggregate = 'incomplete_first_party_only'; dependencies = @($dep | ForEach-Object { $_.r }) })
}
New-Item -ItemType Directory -Path (Split-Path -Parent $OutFile) -Force | Out-Null
[IO.File]::WriteAllText($OutFile, ($bom | ConvertTo-Json -Depth 30), (New-Object System.Text.UTF8Encoding($false)))
Write-Host "SBOM geschrieben: $OutFile ($($fileComps.Count) Dateien, $($dep.Count) externe Abhängigkeiten, $($svc.Count) Dienste)"
