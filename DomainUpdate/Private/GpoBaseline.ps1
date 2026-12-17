# DomainUpdate - Sicherheitsvorlagen per GPO (v4.3): Microsoft Defender, Microsoft 365 Apps, Microsoft Edge, Google Chrome
# Ebenen: Basis (unkritisch, fast überall sinnvoll) < Empfohlen (Microsoft-/Hersteller-Baseline) < Streng (kann Benutzer einschränken)
# Jede Einstellung mit Begründung und Herstellerlink. Bestand: alle Registry.pol aller GPOs werden gelesen.

$script:DULearnEdge = 'https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/'
$script:DUChromeGuide = 'https://services.google.com/fh/files/misc/chromeenterprisesecurityconfigguidedec2024.pdf'
$script:DUAsrDoc = 'https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference'
$script:DUDefGp = 'https://learn.microsoft.com/en-us/defender-endpoint/use-group-policy-microsoft-defender-antivirus'
$script:DUAdmxLinks = [ordered]@{
    Zentralspeicher = 'https://learn.microsoft.com/en-us/troubleshoot/windows-client/group-policy/create-and-manage-central-store'
    Edge = 'https://learn.microsoft.com/en-us/deployedge/configure-microsoft-edge'
    Chrome = 'https://support.google.com/chrome/a/answer/187202'
    Office = 'https://www.microsoft.com/en-us/download/details.aspx?id=49030'
}
$script:DUGpoProducts = [ordered]@{
    Defender = @{ Label = 'Microsoft Defender'; GpoName = 'DomainUpdate - Defender'; Admx = 'WindowsDefender.admx'; Prefix = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender'
                  Hint = 'Nur sinnvoll, wenn Microsoft Defender der aktive Virenschutz ist (bei Fremd-Virenschutz ist Defender passiv). Manipulationsschutz lässt sich nicht per GPO setzen.' }
    Office   = @{ Label = 'Microsoft 365 Apps'; GpoName = 'DomainUpdate - Microsoft 365 Apps'; Admx = 'office16.admx'; Prefix = 'HKCU\Software\Policies\Microsoft\Office\16.0|HKLM\SOFTWARE\Policies\Microsoft\Office\16.0'
                  Hint = 'Makro-Einstellungen gelten für Benutzer (Benutzerteil der GPO). Für die Anzeige im GPO-Editor die Office-ADMX-Vorlagen in den Zentralspeicher kopieren.' }
    Edge     = @{ Label = 'Microsoft Edge'; GpoName = 'DomainUpdate - Edge'; Admx = 'msedge.admx'; Prefix = 'HKLM\SOFTWARE\Policies\Microsoft\Edge|HKLM\SOFTWARE\Policies\Microsoft\EdgeUpdate'
                  Hint = 'Grundlage: Microsoft Security Baseline für Edge. Für die Anzeige im GPO-Editor msedge.admx/msedgeupdate.admx in den Zentralspeicher kopieren.' }
    Chrome   = @{ Label = 'Google Chrome'; GpoName = 'DomainUpdate - Chrome'; Admx = 'chrome.admx'; Prefix = 'HKLM\SOFTWARE\Policies\Google\Chrome|HKLM\SOFTWARE\Policies\Google\Update'
                  Hint = 'Grundlage: Chrome Enterprise Security Configuration Guide (Google). Für die Anzeige im GPO-Editor chrome.admx/google.admx in den Zentralspeicher kopieren.' }
}
function New-DUGpoSetting($Product, $Id, $Level, $Name, $Key, $ValueName, $Type, $Data, $Why, $Doc, $DataStreng = $null) {
    [pscustomobject]@{ Product = $Product; Id = $Id; Level = $Level; Name = $Name; Key = $Key; ValueName = $ValueName; Type = $Type; Data = $Data; DataStreng = $DataStreng; Why = $Why; Doc = $Doc }
}
function Get-DUGpoBaselineSettings {
    # alle Vorlagen-Einstellungen (Daten, testbar)
    $D = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender'; $asr = "$D\Windows Defender Exploit Guard\ASR"
    $s = New-Object System.Collections.Generic.List[object]
    $a = { param($p) $s.Add((New-DUGpoSetting @p)) }
    # --- Defender
    $s.Add((New-DUGpoSetting Defender DEF01 Basis 'Echtzeitschutz eingeschaltet' "$D\Real-Time Protection" DisableRealtimeMonitoring DWord 0 'Echtzeitschutz darf nicht abgeschaltet werden.' $script:DUDefGp))
    $s.Add((New-DUGpoSetting Defender DEF02 Basis 'Cloudschutz (MAPS, erweitert)' "$D\Spynet" SpynetReporting DWord 2 'Cloudbasierter Schutz erkennt neue Schadsoftware in Sekunden.' 'https://learn.microsoft.com/defender-endpoint/cloud-protection-configure'))
    $s.Add((New-DUGpoSetting Defender DEF03 Basis 'Sichere Beispieldateien automatisch senden' "$D\Spynet" SubmitSamplesConsent DWord 1 'Nötig für die Cloud-Analyse unbekannter Dateien (keine Dokumente mit persönlichen Daten).' 'https://learn.microsoft.com/defender-endpoint/cloud-protection-configure'))
    $s.Add((New-DUGpoSetting Defender DEF04 Basis 'Potenziell unerwünschte Apps (PUA) blockieren' $D PUAProtection DWord 1 'Blockiert Adware, Bundles und Krypto-Miner.' 'https://learn.microsoft.com/en-us/defender-endpoint/detect-block-potentially-unwanted-apps-microsoft-defender-antivirus'))
    $s.Add((New-DUGpoSetting Defender DEF05 Basis 'ASR-Regeln aktivieren' "$asr" ExploitGuard_ASR_Rules DWord 1 'Schaltet die Regeln zur Verringerung der Angriffsfläche (ASR) ein.' $script:DUAsrDoc))
    $rules = @(
        ,@('56a863a9-875e-4185-98a7-b882c64b5ce5', 'Missbrauch verwundbarer signierter Treiber blockieren', 'Basis', 1, 1)
        ,@('9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2', 'Diebstahl von Anmeldedaten aus LSASS blockieren', 'Basis', 1, 1)
        ,@('e6db77e5-3df2-4cf1-b95a-636979351e5b', 'Persistenz über WMI-Ereignisabonnements blockieren', 'Basis', 1, 1)
        ,@('be9ba2d9-53ea-4cdc-84e5-9b1eeee46550', 'Ausführbare Inhalte aus E-Mail und Webmail blockieren', 'Empfohlen', 2, 1)
        ,@('d4f940ab-401b-4efc-aadc-ad5f3c50688a', 'Office-Apps dürfen keine Kindprozesse starten', 'Empfohlen', 2, 1)
        ,@('3b576869-a4ec-4529-8536-b80a7769e899', 'Office-Apps dürfen keine ausführbaren Inhalte erstellen', 'Empfohlen', 2, 1)
        ,@('75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84', 'Office-Apps dürfen keinen Code in andere Prozesse einschleusen', 'Empfohlen', 2, 1)
        ,@('d3e037e1-3eb8-44c8-a917-57927947596d', 'JavaScript/VBScript dürfen keine heruntergeladenen Programme starten', 'Empfohlen', 2, 1)
        ,@('5beb7efe-fd9a-4556-801d-275e5ffc04cc', 'Verschleierte Skripte blockieren', 'Empfohlen', 2, 1)
        ,@('92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b', 'Win32-API-Aufrufe aus Office-Makros blockieren', 'Empfohlen', 2, 1)
        ,@('b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4', 'Unsignierte Programme von USB-Datenträgern blockieren', 'Empfohlen', 2, 1)
        ,@('c1db55ab-c21a-4637-bb3f-a12568109d35', 'Erweiterter Schutz vor Ransomware', 'Empfohlen', 2, 1)
        ,@('26190899-1602-49e8-8b27-eb1d0a1ce869', 'Office-Kommunikations-App (Outlook) darf keine Kindprozesse starten', 'Empfohlen', 2, 1)
        ,@('7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c', 'Adobe Reader darf keine Kindprozesse starten', 'Empfohlen', 2, 1)
        ,@('d1e49aac-8f56-4280-b9ba-993a6d77406c', 'Prozesserstellung über PSExec und WMI (nur Überwachung)', 'Streng', 2, 2)
    )
    $n = 6
    foreach ($r in $rules) {
        $why = "ASR-Regel $($r[0]). Werte: 1 = blockieren, 2 = nur überwachen (Ereignis 1122 in Microsoft-Windows-Windows Defender/Operational). Microsoft empfiehlt, neue Regeln erst zu überwachen und dann zu blockieren."
        $s.Add((New-DUGpoSetting Defender ('DEF{0:00}' -f $n) $r[2] "ASR: $($r[1])" "$asr\Rules" $r[0] String ([string]$r[3]) $why $script:DUAsrDoc ([string]$r[4]))); $n++
    }
    $s.Add((New-DUGpoSetting Defender DEF30 Empfohlen 'Cloud-Schutzstufe hoch' "$D\MpEngine" MpCloudBlockLevel DWord 2 'Höhere Erkennungsrate bei unbekannten Dateien.' 'https://learn.microsoft.com/en-us/defender-endpoint/specify-cloud-protection-level-microsoft-defender-antivirus'))
    $s.Add((New-DUGpoSetting Defender DEF31 Empfohlen 'Erweiterte Cloudprüfung (50 Sekunden)' "$D\MpEngine" MpBafsExtendedTimeout DWord 50 'Verdächtige Dateien werden länger in der Cloud geprüft, bevor sie starten dürfen.' 'https://learn.microsoft.com/en-us/defender-endpoint/specify-cloud-protection-level-microsoft-defender-antivirus'))
    $s.Add((New-DUGpoSetting Defender DEF32 Empfohlen 'Netzwerkschutz (gefährliche Websites blockieren)' "$D\Windows Defender Exploit Guard\Network Protection" EnableNetworkProtection DWord 1 'Blockiert Verbindungen zu Phishing-, Exploit- und Schadsoftware-Seiten für alle Programme.' 'https://learn.microsoft.com/defender-endpoint/enable-network-protection'))
    $s.Add((New-DUGpoSetting Defender DEF33 Empfohlen 'Verhaltensüberwachung eingeschaltet' "$D\Real-Time Protection" DisableBehaviorMonitoring DWord 0 'Erkennt Schadsoftware am Verhalten statt nur an Signaturen.' $script:DUDefGp))
    $s.Add((New-DUGpoSetting Defender DEF34 Empfohlen 'Skriptprüfung eingeschaltet' "$D\Real-Time Protection" DisableScriptScanning DWord 0 'Prüft PowerShell-/VBS-/JS-Skripte beim Ausführen (AMSI).' $script:DUDefGp))
    $s.Add((New-DUGpoSetting Defender DEF35 Empfohlen 'Wechseldatenträger bei vollständiger Überprüfung scannen' "$D\Scan" DisableRemovableDriveScanning DWord 0 'USB-Sticks und externe Platten werden mitgeprüft.' $script:DUDefGp))
    $s.Add((New-DUGpoSetting Defender DEF36 Streng 'Überwachter Ordnerzugriff (nur Überwachung)' "$D\Windows Defender Exploit Guard\Controlled Folder Access" EnableControlledFolderAccess DWord 2 'Schützt Dokumentordner vor Ransomware. Erst überwachen (2), dann ggf. blockieren (1) - kann Programme stören.' 'https://learn.microsoft.com/en-us/defender-endpoint/enable-controlled-folders'))
    $s.Add((New-DUGpoSetting Defender DEF37 Streng 'Überwachter Ordnerzugriff: Liste zulässiger Apps verwenden' "$D\Windows Defender Exploit Guard\Controlled Folder Access" ExploitGuard_ControlledFolderAccess_AllowedApplications DWord 1 'Schaltet die Liste der Apps ein, die trotz Überwachtem Ordnerzugriff in Dokumente/Bilder/Desktop schreiben dürfen (siehe DEF38).' 'https://learn.microsoft.com/en-us/defender-endpoint/customize-controlled-folders'))
    $s.Add((New-DUGpoSetting Defender DEF38 Streng 'Überwachter Ordnerzugriff: Remotedesktop (mstsc.exe) zulassen' "$D\Windows Defender Exploit Guard\Controlled Folder Access\AllowedApplications" 'C:\Windows\System32\mstsc.exe' String '0' 'mstsc.exe speichert Default.rdp in Dokumente und wird sonst blockiert. Weitere oft betroffene Programme (z. B. ältere Office-Add-ins, Scanner-/PDF-Software, Fachanwendungen) zuerst im Überwachungsmodus (Ereignis 1124) ermitteln und gezielt freigeben.' 'https://learn.microsoft.com/en-us/defender-endpoint/customize-controlled-folders'))
    # --- Microsoft 365 Apps (Benutzer)
    $O = 'HKCU\Software\Policies\Microsoft\Office\16.0'; $mac = 'https://learn.microsoft.com/en-us/microsoft-365-apps/security/internet-macros-blocked'
    $i = 1
    foreach ($app in 'Word', 'Excel', 'PowerPoint') {
        $s.Add((New-DUGpoSetting Office ('OFF{0:00}' -f $i++) Basis "$app`: Makros aus dem Internet blockieren" "$O\$($app.ToLower())\security" blockcontentexecutionfrominternet DWord 1 'Häufigster Infektionsweg: Makros in Dateien aus E-Mail/Internet (Mark of the Web). Erzwingt die Microsoft-Voreinstellung.' $mac))
        $s.Add((New-DUGpoSetting Office ('OFF{0:00}' -f $i++) Empfohlen "$app`: VBA-Makros deaktivieren (mit Benachrichtigung)" "$O\$($app.ToLower())\security" vbawarnings DWord 2 '2 = deaktiviert mit Benachrichtigung; Streng: 3 = nur digital signierte Makros.' $mac 3))
        $s.Add((New-DUGpoSetting Office ('OFF{0:00}' -f $i++) Empfohlen "$app`: Keine vertrauenswürdigen Speicherorte im Netzwerk" "$O\$($app.ToLower())\security\trusted locations" allownetworklocations DWord 0 'Netzwerkfreigaben als vertrauenswürdige Orte umgehen den Makroschutz.' $mac))
        $s.Add((New-DUGpoSetting Office ('OFF{0:00}' -f $i++) Basis "$app`: Geschützte Ansicht für Internetdateien" "$O\$($app.ToLower())\security\protectedview" disableinternetfilesinpv DWord 0 'Dateien aus dem Internet öffnen zuerst schreibgeschützt in einer Sandbox.' $mac))
    }
    $U = 'HKLM\SOFTWARE\Policies\Microsoft\Office\16.0\Common\OfficeUpdate'; $upd = 'https://learn.microsoft.com/deployoffice/configure-update-settings-microsoft-365-apps'
    $s.Add((New-DUGpoSetting Office OFF20 Basis 'Automatische Office-Updates eingeschaltet' $U enableautomaticupdates DWord 1 'Office-Sicherheitsupdates kommen automatisch.' $upd))
    $s.Add((New-DUGpoSetting Office OFF21 Empfohlen 'Benutzer dürfen Office-Updates nicht abschalten' $U hideenabledisableupdates DWord 1 'Blendet "Updates deaktivieren" in den Office-Kontoeinstellungen aus.' $upd))
    # --- Edge
    $E = 'HKLM\SOFTWARE\Policies\Microsoft\Edge'; $L = $script:DULearnEdge
    $edge = @(
        ,@('EDG01', 'Basis', 'SmartScreen eingeschaltet', $E, 'SmartScreenEnabled', 'DWord', 1, 'Warnt vor Phishing- und Schadsoftware-Seiten und -Downloads.')
        ,@('EDG02', 'Basis', 'SmartScreen blockiert unerwünschte Apps', $E, 'SmartScreenPuaEnabled', 'DWord', 1, 'Blockiert Downloads potenziell unerwünschter Programme.')
        ,@('EDG03', 'Basis', 'Zertifikatfehler nicht übergehbar', $E, 'SSLErrorOverrideAllowed', 'DWord', 0, 'Benutzer können Warnungen bei ungültigen Zertifikaten nicht wegklicken (Schutz vor Man-in-the-Middle).')
        ,@('EDG04', 'Empfohlen', 'SmartScreen-Warnung (Seiten) nicht übergehbar', $E, 'PreventSmartScreenPromptOverride', 'DWord', 1, 'Microsoft Security Baseline.')
        ,@('EDG05', 'Empfohlen', 'SmartScreen-Warnung (Downloads) nicht übergehbar', $E, 'PreventSmartScreenPromptOverrideForFiles', 'DWord', 1, 'Microsoft Security Baseline.')
        ,@('EDG06', 'Empfohlen', 'Keine Standardauthentifizierung über HTTP', $E, 'BasicAuthOverHttpEnabled', 'DWord', 0, 'Verhindert Kennwortübertragung im Klartext.')
        ,@('EDG07', 'Empfohlen', 'Keine Native-Messaging-Hosts auf Benutzerebene', $E, 'NativeMessagingUserLevelHosts', 'DWord', 0, 'Erweiterungen dürfen nur mit vom Admin installierten Programmen kommunizieren.')
        ,@('EDG08', 'Empfohlen', 'Keine unsicheren Anfragen ins private Netz', $E, 'InsecurePrivateNetworkRequestsAllowed', 'DWord', 0, 'Schützt Router, Drucker und interne Dienste vor Angriffen aus Webseiten.')
        ,@('EDG09', 'Empfohlen', 'Kein Neuladen im IE-Modus durch Benutzer', $E, 'InternetExplorerIntegrationReloadInIEModeAllowed', 'DWord', 0, 'Microsoft Security Baseline: IE-Modus nur für vom Admin festgelegte Seiten.')
        ,@('EDG10', 'Empfohlen', 'SharedArrayBuffer nur in isolierten Kontexten', $E, 'SharedArrayBufferUnrestrictedAccessAllowed', 'DWord', 0, 'Microsoft Security Baseline (Schutz vor Seitenkanalangriffen).')
        ,@('EDG11', 'Empfohlen', 'Tippfehler-Domänen-Prüfung (Typosquatting)', $E, 'TyposquattingCheckerEnabled', 'DWord', 1, 'Warnt bei vertippten, gefälschten Domänen.')
        ,@('EDG12', 'Empfohlen', 'Willkommensassistent ausblenden', $E, 'HideFirstRunExperience', 'DWord', 1, 'Komfort: kein Einrichtungsassistent beim ersten Start.')
        ,@('EDG13', 'Streng', 'Integrierten Kennwortmanager abschalten', $E, 'PasswordManagerEnabled', 'DWord', 0, 'Nur wenn ein zentraler Kennwortmanager eingesetzt wird.')
        ,@('EDG14', 'Streng', 'Gefährliche Downloads blockieren', $E, 'DownloadRestrictions', 'DWord', 1, 'Blockiert von SmartScreen als gefährlich eingestufte Downloads.')
        ,@('EDG15', 'Streng', 'Erweiterungen nur nach Freigabe (alle sperren)', "$E\ExtensionInstallBlocklist", '1', 'String', '*', 'Sperrt alle Erweiterungen; erlaubte über ExtensionInstallAllowlist freigeben.')
    )
    foreach ($e in $edge) { $s.Add((New-DUGpoSetting Edge $e[0] $e[1] $e[2] $e[3] $e[4] $e[5] $e[6] $e[7] ($L + ($(if ($e[4] -eq '1') { 'extensioninstallblocklist' } else { $e[4].ToLower() }))))) }
    $s.Add((New-DUGpoSetting Edge EDG20 Basis 'Edge-Updates automatisch' 'HKLM\SOFTWARE\Policies\Microsoft\EdgeUpdate' UpdateDefault DWord 1 'Edge-Sicherheitsupdates werden immer installiert.' 'https://learn.microsoft.com/en-us/deployedge/microsoft-edge-update-policies'))
    # --- Chrome
    $C = 'HKLM\SOFTWARE\Policies\Google\Chrome'; $G = $script:DUChromeGuide
    $chrome = @(
        ,@('CHR01', 'Basis', 'Safe Browsing (Standardschutz)', $C, 'SafeBrowsingProtectionLevel', 'DWord', 1, 'Warnt vor Phishing- und Schadsoftware-Seiten (2 = erweiterter Schutz).')
        ,@('CHR02', 'Basis', 'Zertifikatfehler nicht übergehbar', $C, 'SSLErrorOverrideAllowed', 'DWord', 0, 'Benutzer können Zertifikatwarnungen nicht wegklicken.')
        ,@('CHR03', 'Empfohlen', 'Gefährliche Downloads blockieren', $C, 'DownloadRestrictions', 'DWord', 1, 'Blockiert von Safe Browsing als gefährlich erkannte Downloads.')
        ,@('CHR04', 'Empfohlen', 'Chrome läuft nicht im Hintergrund weiter', $C, 'BackgroundModeEnabled', 'DWord', 0, 'Nach dem Schließen keine Hintergrundprozesse mehr.')
        ,@('CHR05', 'Empfohlen', 'Komponenten-Updates eingeschaltet', $C, 'ComponentUpdatesEnabled', 'DWord', 1, 'Sicherheitskomponenten (z. B. Zertifikatssperrlisten) werden aktualisiert.')
        ,@('CHR06', 'Streng', 'Integrierten Kennwortmanager abschalten', $C, 'PasswordManagerEnabled', 'DWord', 0, 'Nur wenn ein zentraler Kennwortmanager eingesetzt wird.')
        ,@('CHR07', 'Streng', 'Drittanbieter-Cookies blockieren', $C, 'BlockThirdPartyCookies', 'DWord', 1, 'Weniger Tracking; einzelne Webanwendungen können betroffen sein.')
        ,@('CHR08', 'Streng', 'Google-Synchronisierung abschalten', $C, 'SyncDisabled', 'DWord', 1, 'Firmendaten (Lesezeichen, Kennwörter) gelangen nicht in private Google-Konten.')
        ,@('CHR09', 'Streng', 'Erweiterungen nur nach Freigabe (alle sperren)', "$C\ExtensionInstallBlocklist", '1', 'String', '*', 'Sperrt alle Erweiterungen; erlaubte über ExtensionInstallAllowlist freigeben.')
    )
    foreach ($e in $chrome) { $s.Add((New-DUGpoSetting Chrome $e[0] $e[1] $e[2] $e[3] $e[4] $e[5] $e[6] $e[7] $G)) }
    $s.Add((New-DUGpoSetting Chrome CHR20 Basis 'Chrome-Updates automatisch' 'HKLM\SOFTWARE\Policies\Google\Update' UpdateDefault DWord 1 'Chrome-Sicherheitsupdates werden immer installiert.' $script:DUAdmxLinks.Chrome))
    $s
}
$script:DULevelRank = @{ Basis = 1; Empfohlen = 2; Streng = 3 }
function Get-DUGpoBaseline {
    <#
    .SYNOPSIS  Empfohlene GPO-Einstellungen für Defender, Microsoft 365 Apps, Edge, Chrome - mit Begründung und Herstellerlink.
    .EXAMPLE   Get-DUGpoBaseline -Product Edge -Level Empfohlen | Format-Table Id, Name, Data, Doc
    #>
    [CmdletBinding()] param([ValidateSet('Defender', 'Office', 'Edge', 'Chrome')][string[]]$Product, [ValidateSet('Basis', 'Empfohlen', 'Streng')][string]$Level = 'Empfohlen', [string[]]$Id,
                            [ValidateSet('Gpo', 'Lokal')][string]$Area = 'Gpo', [switch]$NoCustom, [hashtable]$Own, [string]$ConfigPath, [hashtable]$Config)
    # eigene Werte (ab v5.3.0): ersetzen die Empfehlung als Soll; Einstellungen mit eigenem Wert gehören unabhängig von der Ebene dazu
    if ($NoCustom) { $Own = @{} } elseif ($null -eq $Own) { $Own = @{}; try { $Own = (Read-DUSecurityValueStore (Get-DUSecurityValueFile -Config $Config -ConfigPath $ConfigPath))[$Area] } catch { Write-DULog "Eigene Sicherheitswerte: $($_.Exception.Message)" 'WARN' } }
    foreach ($x in @(Get-DUGpoBaselineSettings)) {
        if ($Product -and $x.Product -notin $Product) { continue }
        $mine = $Own[[string]$x.Id]
        if ($Id) { if ($x.Id -notin $Id) { continue } } elseif ($script:DULevelRank[$x.Level] -gt $script:DULevelRank[$Level] -and -not $mine) { continue }
        $d = if ($Level -eq 'Streng' -and $null -ne $x.DataStreng) { $x.DataStreng } else { $x.Data }
        $ow = if ($mine) { [string]$mine.Wert } else { $null }
        $x | Select-Object *, @{ n = 'Soll'; e = { if ($null -ne $ow) { $ow } else { $d } } }, @{ n = 'Empfohlen'; e = { $d } }, @{ n = 'EigenerWert'; e = { $ow } },
            @{ n = 'Quelle'; e = { if ($null -ne $ow -and $ow -ne [string]$d) { 'eigener Wert' } else { 'Empfehlung' } } }
    }
}
# ------------------------------ Eigene Werte (ab v5.3.0) ------------------------------
# Config\Sicherheitswerte.json: eigene Werte der Sicherheitsvorlagen (Gpo = per GPO, Lokal = dieser Computer) und der Kennwortrichtlinie
# (Kennwort = Domäne, LokalKennwort = dieser Computer). Wird nie mit ausgeliefert und bei Updates nie überschrieben (Migration sichert sie mit).
# Eigene Werte sind der Maßstab für Prüfung und erneutes Setzen; "Auf Empfehlung zurück" entfernt sie wieder.
$script:DUSecAreas = 'Gpo', 'Lokal'
function ConvertTo-DUHashtable($o) {
    # JSON-Objekt (PSCustomObject) -> Hashtable, rekursiv (PS 5.1 kennt ConvertFrom-Json -AsHashtable nicht) (testbar)
    if ($null -eq $o) { return $null }
    if ($o -is [System.Management.Automation.PSCustomObject]) { $h = @{}; foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = ConvertTo-DUHashtable $p.Value }; return $h }
    if ($o -is [array]) { return ,@($o | ForEach-Object { ConvertTo-DUHashtable $_ }) }
    $o
}
function Get-DUSecurityValueFile {
    param([hashtable]$Config, [string]$ConfigPath)
    $dir = if ($Config -and $Config._ConfigDir) { $Config._ConfigDir } elseif ($ConfigPath) { Split-Path $ConfigPath } else { Join-Path $script:ModuleRoot 'Config' }
    Join-Path $dir 'Sicherheitswerte.json'
}
function Read-DUSecurityValueStore([string]$Path) {
    # liefert immer alle Bereiche; eine unlesbare Datei wird NIE überschrieben (_Broken)
    $s = @{ Version = 1; Gpo = @{}; Lokal = @{}; Kennwort = $null; LokalKennwort = $null; _Path = $Path; _Broken = $false }
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $s }
    try { $j = ConvertTo-DUHashtable (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json) }
    catch { $s._Broken = $true; Write-DULog "Eigene Sicherheitswerte nicht lesbar ($Path): $($_.Exception.Message) - Datei bleibt unverändert, bitte prüfen." 'WARN'; return $s }
    if ($j -is [hashtable]) { foreach ($k in $j.Keys) { if ($k -in $script:DUSecAreas) { if ($j[$k] -is [hashtable]) { $s[$k] = $j[$k] } } elseif ($k -notlike '_*') { $s[$k] = $j[$k] } } }
    $s
}
function Save-DUSecurityValueStore([hashtable]$Store) {
    if ($Store._Broken) { throw "Eigene Sicherheitswerte: '$($Store._Path)' ist nicht lesbar und wird nicht überschrieben. Bitte Datei prüfen oder umbenennen." }
    $out = [ordered]@{}; foreach ($k in @($Store.Keys | Sort-Object)) { if ($k -notlike '_*') { $out[$k] = $Store[$k] } }
    $dir = Split-Path $Store._Path; if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    if (Test-Path -LiteralPath $Store._Path) { Copy-Item -LiteralPath $Store._Path -Destination "$($Store._Path).bak" -Force }
    $tmp = "$($Store._Path).tmp"
    [IO.File]::WriteAllText($tmp, ($out | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($true)))
    Move-Item -LiteralPath $tmp -Destination $Store._Path -Force
}
function Test-DUOwnValueNeeded($Setting, $Value) {
    # eigener Wert nötig, wenn er von der Empfehlung abweicht (bei zwei Empfehlungen - Empfohlen/Streng - von einer davon) (testbar)
    $v = ([string]$Value).Trim()
    ($v -ne [string]$Setting.Data) -or ($null -ne $Setting.DataStreng -and $v -ne [string]$Setting.DataStreng)
}
function Update-DUOwnBaselineValues {
    # merkt sich eigene Werte (Id -> Wert); gleich Empfehlung = eigener Wert entfällt. Liefert die Zahl der Änderungen.
    param([ValidateSet('Gpo', 'Lokal')][string]$Area, [hashtable]$Values, [string[]]$Remove, [string]$GpoName, [hashtable]$Config, [string]$ConfigPath)
    $st = Read-DUSecurityValueStore (Get-DUSecurityValueFile -Config $Config -ConfigPath $ConfigPath)
    $all = @{}; foreach ($x in @(Get-DUGpoBaselineSettings)) { $all[[string]$x.Id] = $x }
    $n = 0; $who = "$env:USERDOMAIN\$env:USERNAME"; $now = (Get-Date).ToString('yyyy-MM-dd HH:mm')
    foreach ($id in @($Remove)) { if ($id -and $st[$Area].ContainsKey([string]$id)) { $st[$Area].Remove([string]$id); $n++ } }
    if ($Values) {
        foreach ($id in @($Values.Keys)) {
            $x = $all[[string]$id]; if (-not $x) { throw "Unbekannte Einstellung '$id'." }
            $v = ([string]$Values[$id]).Trim(); $err = Test-DUGpoValueInput -Type $x.Type -Value $v; if ($err) { throw "$($x.Name): $err" }
            $old = $st[$Area][[string]$id]
            if (Test-DUOwnValueNeeded $x $v) {
                if (-not $old -or [string]$old.Wert -ne $v -or ($GpoName -and [string]$old.Gpo -ne $GpoName)) {
                    $e = @{ Wert = $v; Produkt = $x.Product; Einstellung = $x.Name; Am = $now; Von = $who }; if ($GpoName) { $e.Gpo = $GpoName } elseif ($old -and $old.Gpo) { $e.Gpo = $old.Gpo }
                    $st[$Area][[string]$id] = $e; $n++ }
            } elseif ($old) { $st[$Area].Remove([string]$id); $n++ }
        }
    }
    if ($n) { Save-DUSecurityValueStore $st; Write-DULog "Eigene Sicherheitswerte ($Area): $n Änderung(en) gespeichert in $($st._Path)" 'OK' }
    $n
}
function Get-DUSecurityValue {
    <#
    .SYNOPSIS  Zeigt die eigenen Werte der Sicherheitsvorlagen (statt der Empfehlung), gespeichert in Config\Sicherheitswerte.json.
               -Area Gpo = Vorlagen per GPO (Domäne), Lokal = Vorlagen auf diesem Computer.
    .EXAMPLE   Get-DUSecurityValue | Format-Table Id, Produkt, Einstellung, Wert, Empfohlen, Am
    #>
    [CmdletBinding()] param([ValidateSet('Gpo', 'Lokal')][string]$Area = 'Gpo', [string]$ConfigPath, [hashtable]$Config)
    $st = Read-DUSecurityValueStore (Get-DUSecurityValueFile -Config $Config -ConfigPath $ConfigPath)
    $all = @{}; foreach ($x in @(Get-DUGpoBaselineSettings)) { $all[[string]$x.Id] = $x }
    foreach ($id in @($st[$Area].Keys | Sort-Object)) { $e = $st[$Area][$id]; $x = $all[$id]
        [pscustomobject]@{ Bereich = $Area; Id = $id; Product = $(if ($x) { $x.Product } else { $e.Produkt }); Produkt = $(if ($x) { $script:DUGpoProducts[$x.Product].Label } else { $e.Produkt })
            Einstellung = $(if ($x) { $x.Name } else { "$($e.Einstellung) (in dieser Version nicht mehr enthalten)" }); Wert = [string]$e.Wert
            Empfohlen = $(if ($x) { if ($null -ne $x.DataStreng) { "$($x.Data) (Streng: $($x.DataStreng))" } else { [string]$x.Data } }); Gpo = [string]$e.Gpo; Am = [string]$e.Am; Von = [string]$e.Von }
    }
}
function Set-DUSecurityValue {
    <#
    .SYNOPSIS  Eigenen Wert einer Sicherheitsvorlage festlegen oder entfernen (nur gespeichert, setzt NICHTS in GPO/Registrierung).
               Gesetzt wird danach mit Set-DUGpoBaseline bzw. Set-DULocalBaseline - dann mit den eigenen Werten.
    .EXAMPLE   Set-DUSecurityValue -Id DEF31 -Value 30                 # Erweiterte Cloudprüfung 30 statt 50 Sekunden
    .EXAMPLE   Set-DUSecurityValue -Id DEF31 -Reset                    # wieder Empfehlung
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string[]]$Id, [string]$Value, [switch]$Reset, [ValidateSet('Gpo', 'Lokal')][string]$Area = 'Gpo', [string]$ConfigPath, [hashtable]$Config)
    if (-not $Reset -and -not $PSBoundParameters.ContainsKey('Value')) { throw 'Bitte -Value angeben (oder -Reset für die Empfehlung).' }
    $txt = if ($Reset) { "eigene Werte entfernen (wieder Empfehlung): $($Id -join ', ')" } else { "eigener Wert '$Value' für $($Id -join ', ')" }
    if (-not $PSCmdlet.ShouldProcess((Get-DUSecurityValueFile -Config $Config -ConfigPath $ConfigPath), $txt)) { return }
    if ($Reset) { $null = Update-DUOwnBaselineValues -Area $Area -Remove $Id -Config $Config -ConfigPath $ConfigPath }
    else { $h = @{}; foreach ($i in $Id) { $h[$i] = $Value }; $null = Update-DUOwnBaselineValues -Area $Area -Values $h -Config $Config -ConfigPath $ConfigPath }
    Get-DUSecurityValue -Area $Area -Config $Config -ConfigPath $ConfigPath | Where-Object { $_.Id -in $Id }
}
# ------------------------------ Registry.pol lesen ------------------------------
function ConvertFrom-DURegistryPol {
    # PReg-Format (Registry.pol): Kopf 'PReg' + Version 1, dann [Schlüssel;Wert;Typ;Größe;Daten] in UTF-16LE (testbar)
    param([byte[]]$Bytes, [string]$Hive = 'HKLM')
    if (-not $Bytes -or $Bytes.Length -lt 8 -or [Text.Encoding]::ASCII.GetString($Bytes, 0, 4) -ne 'PReg') { return }
    $i = 8; $n = $Bytes.Length
    $readStr = { $st = $script:pp; $e = $st; while ($e + 1 -lt $n -and -not ($Bytes[$e] -eq 0 -and $Bytes[$e + 1] -eq 0)) { $e += 2 }; $v = [Text.Encoding]::Unicode.GetString($Bytes, $st, $e - $st); $script:pp = $e + 2; $v }
    while ($i + 2 -le $n) {
        if ([BitConverter]::ToChar($Bytes, $i) -ne '[') { $i += 2; continue }
        $script:pp = $i + 2; $key = & $readStr; $script:pp += 2
        $val = & $readStr; $script:pp += 2
        $type = [BitConverter]::ToUInt32($Bytes, $script:pp); $script:pp += 6
        $size = [BitConverter]::ToUInt32($Bytes, $script:pp); $script:pp += 6
        $raw = New-Object byte[] $size; if ($size) { [Array]::Copy($Bytes, $script:pp, $raw, 0, [math]::Min($size, $n - $script:pp)) }
        $script:pp += $size
        $data = switch ($type) { 4 { if ($size -ge 4) { [BitConverter]::ToUInt32($raw, 0) } } 11 { if ($size -ge 8) { [BitConverter]::ToUInt64($raw, 0) } } { $_ -in 1, 2, 7 } { ([Text.Encoding]::Unicode.GetString($raw)).TrimEnd([char]0) -replace [char]0, '|' } default { [BitConverter]::ToString($raw) } }
        [pscustomobject]@{ Key = "$Hive\$key"; ValueName = $val; Type = @{ 1 = 'String'; 2 = 'ExpandString'; 3 = 'Binary'; 4 = 'DWord'; 7 = 'MultiString'; 11 = 'QWord' }[[int]$type]; Data = $data; Deleted = ($val -like '`*`*del*') }
        $i = $script:pp + 2
    }
}
function Get-DUGpoRegistryValue {
    <#
    .SYNOPSIS  Bestand: alle Registrierungs-Richtlinien (Registry.pol, Computer und Benutzer) aller GPOs. Optional nur unter einem Schlüssel-Präfix.
    .EXAMPLE   Get-DUGpoRegistryValue -KeyPrefix 'HKLM\SOFTWARE\Policies\Microsoft\Edge' | Format-Table GpoName, Key, ValueName, Data
    #>
    [CmdletBinding()] param([string[]]$KeyPrefix)
    foreach ($g in @(Get-DUGpo)) {
        foreach ($part in @(@('Machine', 'HKLM'), @('User', 'HKCU'))) {
            $f = Join-Path $g.Path "$($part[0])\Registry.pol"
            if (-not (Test-Path $f)) { continue }
            try { $rows = @(ConvertFrom-DURegistryPol -Bytes ([IO.File]::ReadAllBytes($f)) -Hive $part[1]) } catch { Write-DULog "Registry.pol in '$($g.Name)': $($_.Exception.Message)" 'WARN'; continue }
            foreach ($r in $rows) {
                if ($KeyPrefix -and -not @($KeyPrefix | Where-Object { $r.Key -like "$_*" })) { continue }
                $r | Add-Member -NotePropertyName GpoName -NotePropertyValue $g.Name -PassThru | Add-Member -NotePropertyName LinkedTo -NotePropertyValue $g.LinkedTo -PassThru | Add-Member -NotePropertyName GpoStatus -NotePropertyValue $g.Status -PassThru
            }
        }
    }
}
function Compare-DUGpoBaseline {
    # Soll/Ist-Vergleich (testbar): Baseline-Einträge gegen Registry-Werte aus GPOs
    param([object[]]$Baseline, [object[]]$Values)
    $idx = @{}; foreach ($v in @($Values | Where-Object { -not $_.Deleted })) { $k = "$($v.Key)|$($v.ValueName)".ToLower(); if (-not $idx[$k]) { $idx[$k] = @() }; $idx[$k] += $v }
    foreach ($b in @($Baseline)) {
        $hit = @($idx["$($b.Key)|$($b.ValueName)".ToLower()])
        $ist = @($hit | ForEach-Object { [string]$_.Data } | Sort-Object -Unique)
        $state = if (-not $hit) { 'fehlt' } elseif ($ist.Count -eq 1 -and $ist[0] -eq [string]$b.Soll) { 'OK' } elseif ($ist -contains [string]$b.Soll) { 'widersprüchlich' } else { 'abweichend' }
        [pscustomobject]@{ Ampel = @{ OK = 'Grün'; fehlt = 'Info'; abweichend = 'Gelb'; 'widersprüchlich' = 'Gelb' }[$state]; Status = $state
            Produkt = $script:DUGpoProducts[$b.Product].Label; Product = $b.Product; Id = $b.Id; Ebene = $b.Level; Einstellung = $b.Name; Soll = [string]$b.Soll
            Empfohlen = $(if ($null -ne $b.Empfohlen) { [string]$b.Empfohlen } else { [string]$b.Soll }); Quelle = $(if ($null -ne $b.Empfohlen -and [string]$b.Soll -ne [string]$b.Empfohlen) { 'eigener Wert' } else { 'Empfehlung' }); Ist = $(if ($hit) { $ist -join ' / ' } else { '(nicht gesetzt)' })
            GPO = (@($hit | ForEach-Object GpoName | Sort-Object -Unique) -join '; '); Begruendung = $b.Why; Doku = $b.Doc; Schluessel = "$($b.Key)\$($b.ValueName)"; Typ = $b.Type; RegKey = $b.Key; RegName = $b.ValueName }
    }
}
function Test-DUGpoBaseline {
    <#
    .SYNOPSIS  Prüft, welche empfohlenen Einstellungen (Defender, Microsoft 365 Apps, Edge, Chrome) bereits in IRGENDEINER GPO gesetzt sind,
               abweichen oder fehlen. Mit Begründung und Herstellerlink je Einstellung. Ohne RSAT.
               Eigene Werte (Config\Sicherheitswerte.json) sind der Maßstab statt der Empfehlung (Spalte Quelle); -NoCustom prüft nur gegen die Empfehlung.
    .EXAMPLE   Test-DUGpoBaseline -Level Empfohlen | Format-Table Produkt, Einstellung, Status, Ist, Soll, Quelle, GPO
    #>
    [CmdletBinding()] param([ValidateSet('Defender', 'Office', 'Edge', 'Chrome')][string[]]$Product, [ValidateSet('Basis', 'Empfohlen', 'Streng')][string]$Level = 'Empfohlen',
                            [switch]$NoCustom, [string]$ConfigPath, [hashtable]$Config)
    # Parameter nur übergeben, wenn gesetzt (Windows PowerShell 5.1 lehnt NULL bei ValidateSet ab)
    $ga = @{ Level = $Level; NoCustom = $NoCustom }; if ($Product) { $ga.Product = $Product }; if ($Config) { $ga.Config = $Config } elseif ($ConfigPath) { $ga.ConfigPath = $ConfigPath }
    $bl = @(Get-DUGpoBaseline @ga)
    $pref = @(foreach ($p in @($bl.Product | Sort-Object -Unique)) { $script:DUGpoProducts[$p].Prefix -split '\|' })
    Compare-DUGpoBaseline -Baseline $bl -Values @(Get-DUGpoRegistryValue -KeyPrefix $pref)
}
function Get-DUGpoBaselineTarget {
    # GPO für die Vorlage: die GPO, die bereits die meisten Einstellungen dieses Produkts enthält, sonst 'DomainUpdate - <Produkt>' (testbar)
    param([string]$Product, [object[]]$Values)
    $g = @($Values | Where-Object { $_.GpoName -and $_.GpoName -ne 'Default Domain Policy' } | Group-Object GpoName | Sort-Object Count -Descending)
    if ($g) { $g[0].Name } else { $script:DUGpoProducts[$Product].GpoName }
}
function Test-DUGpoValueInput([string]$Type, $Value) {
    # Prüft einen eigenen Wert: '' = in Ordnung, sonst Fehlertext (testbar)
    $t = ([string]$Value).Trim()
    if ($Type -eq 'DWord') { $n = 0L; if (-not [int64]::TryParse($t, [ref]$n) -or $n -lt 0 -or $n -gt 4294967295) { return "'$t' ist keine gültige Zahl (0 bis 4294967295)." } }
    elseif (-not $t) { return 'Wert darf nicht leer sein.' }
    ''
}
function Set-DUGpoBaseline {
    <#
    .SYNOPSIS  Setzt empfohlene Einstellungen eines Produkts per GPO (Set-GPRegistryValue, RSAT). Standard-GPO: die GPO, die schon Einstellungen
               des Produkts enthält, sonst 'DomainUpdate - <Produkt>' (wird angelegt und mit der Domäne verknüpft). Vorher Backup-GPO.
    .EXAMPLE   Set-DUGpoBaseline -Product Edge -Level Empfohlen -WhatIf
    .EXAMPLE   Set-DUGpoBaseline -Product Defender -Id DEF01, DEF02 -GpoName 'Virenschutz'
    .EXAMPLE   Set-DUGpoBaseline -Product Defender -Id DEF31 -Values @{ DEF31 = 30 }   # eigener Wert, wird gemerkt (Config\Sicherheitswerte.json)
    .EXAMPLE   Set-DUGpoBaseline -Product Edge -Force                                  # alles erneut schreiben (mit den eigenen Werten)
    .NOTES     Eigene Werte (-Values) werden gespeichert und sind danach Maßstab für Prüfung und erneutes Setzen. -NoSave = nur dieses Mal.
               -Force schreibt auch Einstellungen, die schon passen (z. B. nachdem jemand die GPO von Hand geändert hat).
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][ValidateSet('Defender', 'Office', 'Edge', 'Chrome')][string]$Product, [ValidateSet('Basis', 'Empfohlen', 'Streng')][string]$Level = 'Empfohlen',
          [string[]]$Id, [string]$GpoName, [string]$LinkTo, [switch]$OnlyMissing, [hashtable]$Values, [switch]$Force, [switch]$NoSave, [string]$ConfigPath, [hashtable]$Config)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $vals = @(Get-DUGpoRegistryValue -KeyPrefix ($script:DUGpoProducts[$Product].Prefix -split '\|'))
    $ga = @{ Product = $Product; Level = $Level; Config = $cfg }; if ($Id) { $ga.Id = $Id }
    $base = @(Get-DUGpoBaseline @ga)
    # eigene Werte je Einstellung (Id -> Wert), z. B. aus dem Vorschlagsfenster
    if ($Values) { foreach ($b in $base) { if ($Values.ContainsKey([string]$b.Id)) { $nv = ([string]$Values[[string]$b.Id]).Trim(); $err = Test-DUGpoValueInput -Type $b.Type -Value $nv; if ($err) { throw "$($b.Name): $err" }; $b.Soll = $nv } } }
    $cmp = @(Compare-DUGpoBaseline -Baseline $base -Values $vals)
    $todo = @($cmp | Where-Object { -not $OnlyMissing -or $_.Status -eq 'fehlt' } | Where-Object { $Force -or $_.Status -ne 'OK' })
    $save = { if ($Values -and -not $NoSave -and -not $WhatIfPreference) { $own = @{}; foreach ($b in $base) { if ($Values.ContainsKey([string]$b.Id)) { $own[[string]$b.Id] = [string]$b.Soll } }; $null = Update-DUOwnBaselineValues -Area Gpo -Values $own -GpoName $GpoName -Config $cfg } }
    if (-not $todo) { & $save; Write-DULog "$($script:DUGpoProducts[$Product].Label): alle gewählten Einstellungen sind bereits gesetzt." 'OK'; return }
    if (-not $GpoName) { $GpoName = Get-DUGpoBaselineTarget -Product $Product -Values $vals }
    $gpo = @(Get-DUGpo -Name $GpoName)[0]
    if (-not $LinkTo) { $LinkTo = (Get-DUAdContext).Dn }
    $preview = @($todo | ForEach-Object { "$($_.Einstellung): $($_.Ist) -> $($_.Soll)$(if ($_.Quelle -eq 'eigener Wert') { ' (eigener Wert)' })$(if ($_.Status -eq 'OK') { ' (erneut)' })" })
    $other = @($todo | Where-Object { $_.GPO -and $_.GPO -notmatch [regex]::Escape($GpoName) })
    $warn = if ($other) { " Hinweis: $($other.Count) Einstellung(en) sind in anderen GPOs anders gesetzt ($((@($other.GPO | Sort-Object -Unique)) -join ', ')) - es gewinnt die GPO mit der höheren Priorität." } else { '' }
    Write-DULog "Vorlage $($script:DUGpoProducts[$Product].Label) ($Level) in GPO '$GpoName'$(if (-not $gpo) { ' (neu)' }): $($preview -join '; ')$warn"
    if (-not $PSCmdlet.ShouldProcess($GpoName, "$($todo.Count) Einstellung(en) $($script:DUGpoProducts[$Product].Label) setzen")) { return [pscustomobject]@{ GpoName = $GpoName; New = (-not $gpo); Count = $todo.Count; Preview = $preview; Warning = $warn } }
    Assert-DUModule GroupPolicy
    $hasUser = [bool]@($todo | Where-Object { $_.Schluessel -like 'HKCU*' }); $hasMachine = [bool]@($todo | Where-Object { $_.Schluessel -like 'HKLM*' })
    if (-not $gpo) {
        $st = if ($hasUser -and $hasMachine) { 'AllSettingsEnabled' } elseif ($hasUser) { 'ComputerSettingsDisabled' } else { 'UserSettingsDisabled' }
        $null = New-DUGpo -Name $GpoName -LinkTo $LinkTo -Status $st -Comment "Sicherheitsvorlage $($script:DUGpoProducts[$Product].Label) (DomainUpdate)" -Confirm:$false
        Start-Sleep -Seconds 2
    } else {
        try { Backup-DUGpo -Name $GpoName -Comment "vor Vorlage $Product" -Config $cfg | Out-Null } catch { throw "Sicherung fehlgeschlagen - keine Änderung ($($_.Exception.Message))" }
        if (($hasUser -and $gpo.Status -in 'Benutzer aus', 'alles aus') -or ($hasMachine -and $gpo.Status -in 'Computer aus', 'alles aus')) { Write-DULog "GPO '$GpoName' hat den betroffenen Teil deaktiviert (Status: $($gpo.Status)) - Einstellungen werden geschrieben, wirken aber erst nach Aktivieren." 'WARN' }
    }
    & $save
    $n = 0
    foreach ($t in $todo) {
        # Schlüssel und Wertname getrennt (Wertnamen können selbst Pfade sein, z. B. DEF38 C:\Windows\System32\mstsc.exe)
        $key = if ($t.RegKey) { $t.RegKey } else { Split-Path $t.Schluessel -Parent }; $vn = if ($t.RegName) { $t.RegName } else { Split-Path $t.Schluessel -Leaf }
        $v = if ($t.Typ -eq 'DWord') { [int]$t.Soll } else { [string]$t.Soll }
        try { Set-GPRegistryValue -Name $GpoName -Key $key -ValueName $vn -Type $t.Typ -Value $v -ErrorAction Stop | Out-Null; $n++ } catch { Write-DULog "$($t.Einstellung): $($_.Exception.Message)" 'ERROR' }
    }
    Write-DULog "Vorlage $($script:DUGpoProducts[$Product].Label): $n von $($todo.Count) Einstellung(en) in GPO '$GpoName' gesetzt. Gilt nach gpupdate bzw. Neustart/Anmeldung.$warn" 'OK'
    [pscustomobject]@{ GpoName = $GpoName; New = (-not $gpo); Count = $n; Preview = $preview; Warning = $warn }
}

function Invoke-DUGpoBaselineInteractive {
    <#
    .SYNOPSIS  Konsole: Vorschlag Einstellung für Einstellung durchgehen (mit Erläuterung und Herstellerlink), je Einstellung J/N/eigener Wert,
               danach Zusammenfassung und EINE Rückfrage (Standard Nein). Gesetzt wird mit Set-DUGpoBaseline (vorher Backup-GPO).
    .EXAMPLE   Invoke-DUGpoBaselineInteractive -Product Edge -Level Empfohlen
    #>
    [CmdletBinding()] param([ValidateSet('Defender', 'Office', 'Edge', 'Chrome')][string[]]$Product, [ValidateSet('Basis', 'Empfohlen', 'Streng')][string]$Level = 'Empfohlen', [string]$ConfigPath, [hashtable]$Config)
    $ta = @{ Level = $Level }; if ($Product) { $ta.Product = $Product }
    $rows = @(Test-DUGpoBaseline @ta | Where-Object { $_.Status -ne 'OK' })
    if (-not $rows) { Write-Host 'Alle Einstellungen sind bereits wie empfohlen gesetzt.' -ForegroundColor Green; return }
    $pick = New-Object System.Collections.Generic.List[object]; $all = $false; $i = 0
    foreach ($r in $rows) { $i++
        $val = [string]$r.Soll
        if (-not $all) {
            Write-Host ''; Write-Host ("[{0}/{1}] {2} - {3}  ({4})" -f $i, $rows.Count, $r.Produkt, $r.Einstellung, $r.Status) -ForegroundColor Cyan
            Write-Host "   Warum:     $($r.Begruendung)"; Write-Host "   Ist:       $($r.Ist)$(if ($r.GPO) { " (GPO: $($r.GPO))" })"; Write-Host "   Empfohlen: $($r.Soll)   ($($r.Typ), $($r.Schluessel))"; Write-Host "   Anleitung: $($r.Doku)"
            $a = (Read-Host '   Setzen? J = ja, N = nein, W = eigener Wert, A = alle restlichen, Q = Ende [N]').Trim().ToUpper()
            if ($a -eq 'Q') { break }
            if ($a -eq 'A') { $all = $true }
            elseif ($a -eq 'W') { do { $val = (Read-Host "   Wert (Empfehlung $($r.Soll))").Trim(); $e = Test-DUGpoValueInput -Type $r.Typ -Value $val; if ($e) { Write-Host "   $e" -ForegroundColor Yellow } } while ($e) }
            elseif ($a -ne 'J') { continue }
        }
        $pick.Add([pscustomobject]@{ Product = $r.Product; Produkt = $r.Produkt; Id = $r.Id; Einstellung = $r.Einstellung; Ist = $r.Ist; Wert = $val })
    }
    if (-not $pick.Count) { Write-Host 'Nichts ausgewählt.'; return }
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $plan = foreach ($g in @($pick | Group-Object Product)) {
        $vals = @{}; foreach ($x in $g.Group) { $vals[[string]$x.Id] = $x.Wert }
        $pv = Set-DUGpoBaseline -Product $g.Name -Level $Level -Id @($g.Group | ForEach-Object Id) -Values $vals -Config $cfg -WhatIf
        [pscustomobject]@{ Product = $g.Name; Values = $vals; Ids = @($g.Group | ForEach-Object Id); Preview = $pv }
    }
    Write-Host ''; Write-Host 'Zusammenfassung:' -ForegroundColor Cyan
    foreach ($p in $plan) { if ($p.Preview) { Write-Host " GPO '$($p.Preview.GpoName)'$(if ($p.Preview.New) { ' (NEU, verknüpft mit der Domäne)' }):"; foreach ($l in @($p.Preview.Preview)) { Write-Host "   $l" }; if ($p.Preview.Warning) { Write-Host "  $($p.Preview.Warning)" -ForegroundColor Yellow } } }
    $ok = (Read-Host 'So ausführen? J/N [N]').Trim().ToUpper()
    if ($ok -ne 'J') { Write-Host 'Abgebrochen - nichts geändert.'; return }
    foreach ($p in $plan) { Set-DUGpoBaseline -Product $p.Product -Level $Level -Id $p.Ids -Values $p.Values -Config $cfg -Confirm:$false }
}
# ------------------------------ ADMX-Zentralspeicher ------------------------------
function Test-DUAdmxStore {
    <# .SYNOPSIS  Prüft den ADMX-Zentralspeicher (SYSVOL\Policies\PolicyDefinitions) auf die Vorlagen für Defender, Office, Edge, Chrome - mit Download-Links. #>
    [CmdletBinding()] param()
    $ctx = Get-DUAdContext
    $store = "\\$($ctx.Dns)\SYSVOL\$($ctx.Dns)\Policies\PolicyDefinitions"
    $exists = Test-Path $store
    [pscustomobject]@{ Ampel = $(if ($exists) { 'Grün' } else { 'Gelb' }); Vorlage = 'Zentralspeicher'; Datei = $store; Vorhanden = $exists; Hinweis = $(if ($exists) { 'vorhanden' } else { 'fehlt - der GPO-Editor nutzt dann die lokalen Vorlagen des Admin-PCs' }); Download = $script:DUAdmxLinks.Zentralspeicher }
    foreach ($p in $script:DUGpoProducts.Keys) {
        $f = $script:DUGpoProducts[$p].Admx; $has = $exists -and (Test-Path (Join-Path $store $f))
        $dl = switch ($p) { 'Defender' { $script:DUAdmxLinks.Zentralspeicher } 'Office' { $script:DUAdmxLinks.Office } 'Edge' { $script:DUAdmxLinks.Edge } 'Chrome' { $script:DUAdmxLinks.Chrome } }
        [pscustomobject]@{ Ampel = $(if ($has) { 'Grün' } else { 'Info' }); Vorlage = $script:DUGpoProducts[$p].Label; Datei = $f; Vorhanden = $has
            Hinweis = $(if ($has) { 'vorhanden' } elseif ($p -eq 'Defender') { 'Teil der Windows-Vorlagen: PolicyDefinitions eines aktuellen Windows 11/Server 2025 in den Zentralspeicher kopieren' } else { 'fehlt - Einstellungen wirken trotzdem, erscheinen im GPO-Editor aber nur als "Zusätzliche Registrierungseinstellungen"' }); Download = $dl }
    }
}
function Install-DUAdmx {
    <#
    .SYNOPSIS  Kopiert ADMX/ADML-Vorlagen aus einem (entpackten) Ordner in den Zentralspeicher. Vorhandene Dateien werden vorher nach Cache\AdmxBackup gesichert.
    .EXAMPLE   Install-DUAdmx -Folder 'D:\Downloads\MicrosoftEdgePolicyTemplates\windows\admx' -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$Folder, [string[]]$Language = @('de-DE', 'en-US'), [string]$ConfigPath, [hashtable]$Config)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $ctx = Get-DUAdContext
    $store = "\\$($ctx.Dns)\SYSVOL\$($ctx.Dns)\Policies\PolicyDefinitions"
    $admx = @(Get-ChildItem -LiteralPath $Folder -Recurse -Filter *.admx -ErrorAction Stop | Where-Object { $_.FullName -notmatch '\\(adm|mac|linux)\\' })
    if (-not $admx) { throw "Keine .admx-Dateien in $Folder gefunden." }
    $root = Split-Path $admx[0].FullName
    $files = @(foreach ($a in @(Get-ChildItem -LiteralPath $root -Filter *.admx)) {
        [pscustomobject]@{ Src = $a.FullName; Dst = Join-Path $store $a.Name }
        foreach ($l in $Language) { $adml = Join-Path (Join-Path $root $l) ($a.BaseName + '.adml'); if (Test-Path $adml) { [pscustomobject]@{ Src = $adml; Dst = Join-Path (Join-Path $store $l) ($a.BaseName + '.adml') } } }
    })
    $new = @($files | Where-Object { -not (Test-Path $_.Dst) }).Count
    if (-not $PSCmdlet.ShouldProcess($store, "$($files.Count) Vorlagendatei(en) kopieren ($new neu, $($files.Count - $new) ersetzen)$(if (-not (Test-Path $store)) { ' - Zentralspeicher wird angelegt' })")) { return [pscustomobject]@{ Store = $store; Files = $files.Count; New = $new } }
    $bk = Join-Path (Join-Path (Split-Path $cfg.Reporting.OutputPath -Parent) 'Cache\AdmxBackup') (Get-Date -Format 'yyyyMMdd-HHmmss')
    foreach ($f in $files) {
        if (Test-Path $f.Dst) { $b = Join-Path $bk ($f.Dst.Substring($store.Length).TrimStart('\')); New-Item -ItemType Directory -Path (Split-Path $b) -Force | Out-Null; Copy-Item -LiteralPath $f.Dst -Destination $b -Force }
        New-Item -ItemType Directory -Path (Split-Path $f.Dst) -Force | Out-Null
        Copy-Item -LiteralPath $f.Src -Destination $f.Dst -Force
    }
    Write-DULog "$($files.Count) ADMX/ADML-Datei(en) nach $store kopiert$(if (Test-Path $bk) { ", Sicherung: $bk" })." 'OK'
    [pscustomobject]@{ Store = $store; Files = $files.Count; New = $new; Backup = $(if (Test-Path $bk) { $bk } else { '' }) }
}
