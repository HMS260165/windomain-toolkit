@{
    # -------------------------------------------------------------------------
    # Zielauswahl im Active Directory
    # -------------------------------------------------------------------------
    Targets = @{
        SearchBase          = ''          # z. B. 'OU=Clients,DC=firma,DC=local'  (leer = ganze Domäne)
        LdapFilter          = ''          # optional zusätzlicher LDAP-Filter
        Type                = 'Workstations'  # Workstations, Servers oder All
        MaxLastLogonDays    = 30          # veraltete Computerkonten ignorieren (0 = aus)
        ExcludeComputers    = @()         # z. B. @('PC-KASSE01','LAB-*')
    }

    # -------------------------------------------------------------------------
    # Ausführung
    # -------------------------------------------------------------------------
    Execution = @{
        ThrottleLimit       = 25          # parallel bearbeitete Clients
        TimeoutMinutes      = 120         # max. Laufzeit pro Client
        StallMinutes        = 10          # Hinweis, wenn sich der Status so lange nicht ändert
        WinRMPort           = 5985         # 5986 bei UseSSL
        UseSSL              = $false       # WinRM über HTTPS (vorher Enable-DUWinRMHttps auf den Clients, Zertifikat aus eigener CA)
        WorkDir             = 'C:\ProgramData\DomainUpdate'
        SkipIfBusy          = $true       # Computer auslassen, auf denen gerade installiert wird (Windows Update, MSI, winget ...)
        BusyWaitMinutes     = 5           # so lange warten (alle 30 s neu prüfen), bevor ein beschäftigter Computer ausgelassen wird
        Inventory           = $true       # Software-Inventar mit erfassen (Basis für CVE-Priorisierung)
        InstallRetries      = 2           # Worker-Verteilung: Wiederholungen bei vorübergehenden Fehlern (WinRM, Netz, Zeitüberschreitung)
        RetryDelaySeconds   = 30          # Wartezeit vor der ersten Wiederholung (verdoppelt sich je Versuch)
    }

    # -------------------------------------------------------------------------
    # Windows Update
    # -------------------------------------------------------------------------
    WindowsUpdate = @{
        Enabled             = $true
        Source              = 'Default'   # ohne WSUS = direkt Windows Update. 'MicrosoftUpdate' = zusätzlich andere MS-Produkte (Achtung Server: auch SQL-Server-Updates)
        IncludeCategories   = @('Security Updates','Critical Updates','Update Rollups','Updates','Definition Updates',
                                'Sicherheitsupdates','Kritische Updates','Updaterollups','Definitionsupdates')
        IncludeDrivers      = $false
        ExcludeKB           = @()         # z. B. @('KB5034441')
        ExcludeTitlePattern = @('*Preview*','*Vorschau*','*Feature update*','*Funktionsupdate*')   # Funktionsupdates steuert ab v5.1 die Freigabeliste (FeatureUpdates)
    }

    # -------------------------------------------------------------------------
    # Windows-Funktionsupdates (z. B. Windows 11 26H2) nur mit Freigabe (ab v5.1.0)
    # Freigaben: GUI "Updates und Software > Freigaben (Funktionsupdates, Hauptversionen)",
    #            Updates\Freigaben.cmd oder Set-DUApproval. Ablage Config\Approvals.json
    # -------------------------------------------------------------------------
    FeatureUpdates = @{
        Manage              = $true        # Zielversion (Richtlinie TargetReleaseVersion) auf den Clients setzen:
                                           # ohne Freigabe bleibt jeder PC auf seiner Version, mit Freigabe wird auf die freigegebene Version angehoben
        ProductVersion      = 'Windows 11' # Produkt für neue Freigaben
    }

    # -------------------------------------------------------------------------
    # Third-Party über winget
    # -------------------------------------------------------------------------
    Winget = @{
        Enabled             = $true
        IncludeIds          = @()         # leer = alle aktualisierbaren Pakete; sonst Whitelist (Wildcards erlaubt)
        ExcludeIds          = @('Microsoft.Office*','Microsoft.Teams*')   # z. B. zentral verwaltete Software
        InstallIds          = @()         # Pakete, die auf allen Zielen installiert sein sollen, z. B. @('7zip.7zip','Notepad++.Notepad++')
        Force               = $false
        Retries             = 2           # Wiederholungen bei vorübergehenden Fehlern (andere Installation läuft, Download, Quelle)
        TimeoutMinutes      = 30          # Zeitlimit je Paket; hängende Installer werden danach beendet
        MajorUpgradeApproval  = $true     # neue Hauptversion (z. B. 24.x -> 25.x) erst nach Freigabe installieren (ab v5.1.0)
        MajorUpgradeExemptIds = @('Google.Chrome*','Microsoft.Edge*','Mozilla.Firefox*','Brave.Brave*','Opera.Opera*',
                                  'Vivaldi.Vivaldi','Mozilla.Thunderbird*','Microsoft.VCRedist*','Microsoft.DotNet*','Microsoft.WindowsAppRuntime*')   # wechseln ständig die Hauptversion: ohne Freigabe
    }

    # -------------------------------------------------------------------------
    # Chocolatey (optional, nur wenn auf Clients vorhanden)
    # -------------------------------------------------------------------------
    Chocolatey = @{
        Enabled             = $false
        ExcludeIds          = @()
    }

    # -------------------------------------------------------------------------
    # Neustart
    # -------------------------------------------------------------------------
    Reboot = @{
        Mode                = 'None'       # None (Standard: aus), IfRequired, Force - bewusst einschalten
        DelayMinutes        = 15           # Vorwarnzeit für angemeldete Benutzer
        SkipIfUserLoggedOn  = $false       # true = bei angemeldetem Benutzer nicht neu starten
        Servers             = $false       # Server automatisch neu starten? Standard: nein (nur melden)
        At                  = ''           # leer = direkt nach dem Update; '22:00' = zur nächsten 22:00 Uhr; '13.12.2026 22:00' = fester Termin
        Message             = 'Ihr Computer wird zur Installation von Sicherheitsupdates in {0} Minuten neu gestartet. Bitte speichern Sie Ihre Arbeit.'
        MaxBusyWaitMinutes  = 0            # vor JEDEM Neustart/Herunterfahren auf laufende Installationen warten: 0 = bis sie durch ist, sonst max. Minuten (danach entfällt er)
    }

    # -------------------------------------------------------------------------
    # Zentraler Download-Cache (Standard): der Update-Server lädt einmal, die Clients holen von der Freigabe.
    # Fehlt dort etwas oder ist der Server nicht erreichbar, lädt der Client selbst aus dem Internet.
    # Einrichten: GUI Menü "Cache > Cache einrichten" bzw. Initialize-DUCache
    # -------------------------------------------------------------------------
    Cache = @{
        Enabled               = $true
        Path                  = 'C:\DomainUpdate\Cache\Content'               # Ordner auf dem Update-Server
        Share                 = ''           # leer = automatisch \\<Update-Server>.<Domäne>\DomainUpdateCache$ (wird beim ersten Lauf angelegt)
        WindowsUpdate         = $true        # Windows-Update-Dateien zentral laden
        Winget                = $true        # winget-Installer zentral laden (winget download)
        WingetArchitecture    = 'x64'
        PrefetchAfterScan     = $true        # nach jedem Scan fehlende Dateien laden
        PrefetchBeforeInstall = $true        # vor "Alles installieren"/Ringen kurz scannen und laden
        KeepDays              = 60           # Dateien älter als 60 Tage löschen
    }

    # -------------------------------------------------------------------------
    # Priorisierung nach Schwachstellen (optional, braucht Internet vom Update-Server)
    # -------------------------------------------------------------------------
    Vulnerability = @{
        Enabled             = $true        # KEV/EPSS abgleichen und Spalte "Priorität" füllen
        UseEpss             = $true        # EPSS-Wahrscheinlichkeit von api.first.org abfragen
        EpssHigh            = 0.1          # ab 10 % Ausnutzungswahrscheinlichkeit (30 Tage) -> P2 Hoch
        Proxy               = ''           # z. B. 'http://proxy:8080' (Anmeldung mit dem aktuellen Konto)
        CachePath           = ''           # leer = <Report-Ordner>\..\Cache
        KevUrl              = ''           # leer = CISA-Standard-Feed
    }

    # -------------------------------------------------------------------------
    # Update-Ringe (optional): automatische Läufe nacheinander, je Ring eigenes Wartungsfenster
    # Einrichten: GUI-Tab "Automatik" -> "Zeitpläne einrichten" oder Register-DURingSchedule
    # -------------------------------------------------------------------------
    Rings = @{
        List = @(
            @{ Name = 'Pilot';  Enabled = $true;  Computers = @('WSCLIENT');  SearchBase = ''; Type = 'Workstations'
               Days = @('Wednesday'); Time = '12:00'; Window = '';            RebootMode = 'None'; RebootAt = '18:00'; WakeOnLan = $false }
            @{ Name = 'Breite'; Enabled = $true;  Computers = @(); SearchBase = 'OU=Computer,DC=contoso,DC=local'; Type = 'Workstations'
               Days = @('Friday');    Time = '12:00'; Window = '';            RebootMode = 'None'; RebootAt = '18:00'; WakeOnLan = $true
               RequireRing = 'Pilot'; DelayDays = 2; MaxFailedPercent = 20; RequireWithinDays = 7 }
            @{ Name = 'Server'; Enabled = $false; Computers = @('SRV-DB01', 'SRV-WEB01'); SearchBase = ''; Type = 'Servers'
               Days = @('Saturday');  Time = '22:00'; Window = '21:00-05:00'; RebootMode = 'None'; RebootAt = ''; RebootServers = $true
               RequireRing = 'Breite'; DelayDays = 1; MaxFailedPercent = 10; RequireWithinDays = 7 }
        )
    }

    # -------------------------------------------------------------------------
    # Benachrichtigung nach jedem Lauf (optional)
    # -------------------------------------------------------------------------
    Notify = @{
        Enabled             = $false
        TeamsWebhook        = ''           # URL aus Teams: Kanal > Workflows > "Beim Empfang einer Webhookanforderung in einem Kanal posten"
        Mail                = $false       # zusätzlich per Mail (Server/Absender/Empfänger unter Reporting)
        OnlyOnProblems      = $false       # nur melden, wenn es Fehler/Offline/Beschäftigt gab
        IncludeScans        = $false       # auch reine Scans melden
    }

    # -------------------------------------------------------------------------
    # Wake-on-LAN (optional): ausgeschaltete Computer vor dem Lauf wecken
    # -------------------------------------------------------------------------
    WakeOnLan = @{
        Enabled             = $false       # bei jedem Lauf; sonst nur in Ringen mit WakeOnLan = $true oder per GUI-Häkchen
        WaitSeconds         = 180          # so lange auf das Hochfahren warten
        DhcpServer          = ''           # optional: MAC-Adressen aus DHCP-Leases (sonst aus früheren Läufen)
        ExtraBroadcast      = @()          # optional weitere Broadcast-Adressen, z. B. @('192.168.1.255')
        ShutdownAfter       = $false       # geweckte Computer ohne angemeldeten Benutzer danach herunterfahren
    }

    # -------------------------------------------------------------------------
    # Compliance-Dashboard (Patchstand über die Zeit)
    # -------------------------------------------------------------------------
    Compliance = @{
        Enabled             = $true        # nach jedem Lauf je Computer eine Zeile in <Reports>\..\History\compliance.csv
        GreenDays           = 14           # grün: in den letzten 14 Tagen vollständig aktuell
        YellowDays          = 30           # gelb: bis 30 Tage, rot: länger / nie / P1 seit > 7 Tagen offen
    }

    # -------------------------------------------------------------------------
    # Reports / Logs
    # -------------------------------------------------------------------------
    Reporting = @{
        OutputPath          = 'C:\DomainUpdate\Reports'
        KeepDays            = 90
        SmtpServer          = ''           # optional: Report per Mail
        SmtpPort            = 25
        SmtpUseSsl          = $false
        MailFrom            = ''
        MailTo              = @()
    }

    # -------------------------------------------------------------------------
    # Netzwerkscan (Netzwerk & Domäne): SNMP für Drucker/Switches, Änderungserkennung
    # -------------------------------------------------------------------------
    Network = @{
        Snmp                = $true        # SNMP v2c bei Nicht-Windows-Geräten abfragen (Modell, Seriennr., Toner)
        SnmpCommunity       = 'public'
        NotifyChanges       = $true        # neue unbekannte Geräte per Teams/Mail melden
        NotifyAllChanges    = $false       # zusätzlich IP-/Namens-/Dienständerungen und verschwundene Geräte melden
        SubnetScan          = $true        # Netze ohne eigene Netzwerkkarte von einem verwalteten Computer dort scannen lassen (MAC, Hersteller, Gateway)
        SubnetWorker        = @{}          # optional fest vorgeben, z. B. @{ '192.168.2.0/24' = 'PC-FILIALE01' } - leer = automatisch
        SubnetGateway       = @{}          # optional fest vorgeben, z. B. @{ '192.168.2.0/24' = '192.168.2.1' } - leer = automatisch
    }

    # -------------------------------------------------------------------------
    # Benutzerverwaltung (New-DUUser): Anmeldename-Muster {g}=Vorname {g1}=1. Buchstabe {s}=Nachname
    # -------------------------------------------------------------------------
    Users = @{
        LoginPattern        = '{g}.{s}'
        HomeRoot            = ''           # z. B. '\\SERVER01\Home$' - leer = wie Vorlage
        HomeDrive           = 'H:'
    }

    # -------------------------------------------------------------------------
    # Drucker (v3.9): Druckserver - leer = Server mit im AD veröffentlichten Druckern
    # -------------------------------------------------------------------------
    Printers = @{
        Servers             = @()          # z. B. @('SERVER01')
    }

    # -------------------------------------------------------------------------
    # AD-Hygiene (v4.0): Prüfung mit Ampel, Korrekturen nur auf Rückfrage
    # -------------------------------------------------------------------------
    AdHealth = @{
        StaleDays           = 90           # Konten ohne Anmeldung seit x Tagen = inaktiv
        KrbtgtDays          = 180          # krbtgt-Kennwort spätestens nach x Tagen erneuern
        BackupDays          = 7            # AD-Sicherung max. x Tage alt
        NtpServers          = @('0.de.pool.ntp.org', '1.de.pool.ntp.org', 'ptbtime1.ptb.de')   # für den PDC-Emulator
        DisabledOu          = ''           # deaktivierte Konten hierhin verschieben (DN), leer = nicht verschieben
        Exclude             = @()          # Konten/Computer, die nie als inaktiv gemeldet werden (z. B. Dienstkonten)
        ShareExclude        = @()          # Freigaben mit gewollten Schreibrechten für alle (z. B. 'SERVER01\Austausch' oder 'Austausch')
    }

    # -------------------------------------------------------------------------
    # Geräte-Hygiene (v4.4): Arbeitsstationen und Server, alle Werte optional (Standard im Code)
    # -------------------------------------------------------------------------
    DeviceHealth = @{
        Days                = 14           # Ereignisprotokolle der letzten x Tage auswerten
        TempDays            = 7            # Temp-Dateien älter als x Tage gelten als löschbar
        TempWarnMB          = 1024         # Hinweis ab dieser Temp-Größe (MB)
        UptimeDays          = 30           # Hinweis, wenn länger nicht neu gestartet
        FreePercent         = 10           # Hinweis unter x % frei auf dem Systemlaufwerk
        FailedLogonWarn     = 20           # Hinweis ab x fehlgeschlagenen Anmeldungen im Zeitraum
        AdminName           = 'WS_Admin'   # eigenes lokales Admin-Konto (per Windows LAPS verwaltet)
        AllowedAdmins       = @()          # weitere erlaubte lokale Administratoren (Namen)
        Exclude             = @()          # Geräte, die nicht bewertet werden
    }

    # -------------------------------------------------------------------------
    # Druckerhygiene (v4.5): alle Werte optional (Standard im Code). SNMP-Community aus Network.SnmpCommunity.
    # -------------------------------------------------------------------------
    PrinterHealth = @{
        UnusedDays          = 90           # Hinweis, wenn ein Drucker so lange nicht benutzt wurde (Druckprotokoll)
        JobHours            = 24           # Druckaufträge älter als x Stunden gelten als hängend
        DriverAgeYears      = 4            # Hinweis bei Treibern älter als x Jahre
        TonerWarn           = 10           # Hinweis bei Verbrauchsmaterial unter x %
        NameMaxLen          = 30           # empfohlene maximale Länge des Druckernamens
        PortCheck           = $true        # offene Dienste am Drucker prüfen (Telnet/FTP/HTTP/HTTPS, nur Verbindungstest)
        Exclude             = @()          # Drucker ('Name' oder 'SERVER\Name'), die nicht bewertet werden
    }

    # -------------------------------------------------------------------------
    # Netzwerkgeräte, Fernwartungskarten, Treiber/BIOS (v4.6): alle Werte optional (Standard im Code)
    # -------------------------------------------------------------------------
    NetDeviceHealth = @{
        KevMonths           = 24           # aktiv ausgenutzte Lücken (CISA KEV) der letzten x Monate berücksichtigen
        CertWarnDays        = 30           # Warnung, wenn das Zertifikat der Weboberfläche in x Tagen abläuft
        DriverAgeYears      = 3            # Hinweis bei Treibern älter als x Jahre
        BiosAgeYears        = 2            # Hinweis bei BIOS/UEFI älter als x Jahre
        Exclude             = @()          # IP-Adressen, die nicht geprüft werden
    }

    # -------------------------------------------------------------------------
    # Überwachung (ab v4.7, optional): Zertifikate, Datensicherung, Update-Priorisierung
    # -------------------------------------------------------------------------
    Monitoring = @{
        CertWarnDays        = 30           # Rot, wenn ein Zertifikat in x Tagen abläuft
        CertInfoDays        = 60           # Gelb, wenn ein Zertifikat in x Tagen abläuft
        Urls                = @()          # zusätzliche HTTPS-Adressen, z. B. @('mail.firma.de:443', 'portal.firma.de')
        BackupMaxHours      = 26           # Rot, wenn die letzte erfolgreiche Sicherung älter ist
        BackupHost          = ''           # Nur für virtuelle Maschinen, deren Sicherung nicht auf dem eigenen Hyper-V-Host läuft (z. B. VMware): Computer mit der Sicherungssoftware
        BackupSkipFreeDays  = $true        # Wochenenden und Feiertage zählen beim Alter der Sicherung nicht mit
        HolidayRegion       = 'NW'         # Bundesland: BW BY BE BB HB HH HE MV NI NW RP SL SN ST SH TH, 'DE' = nur bundesweite Feiertage
        FreeDays            = @('24.12.', '31.12.')   # weitere freie Tage: 'TT.MM.' jedes Jahr, 'TT.MM.JJJJ' einmalig (z. B. Brückentage, Betriebsferien)
        ShadowMaxHours      = 48           # Gelb, wenn die letzte Schattenkopie älter ist
        RunDays             = 30           # Update-Übersicht: Läufe der letzten x Tage auswerten
    }

    # -------------------------------------------------------------------------
    # Zeitgesteuerte Dokumentation (Register-DUDocSchedule / Dokumentation\Doku-Zeitplan.cmd)
    # -------------------------------------------------------------------------
    Documentation = @{
        Day                 = 1            # Tag im Monat
        Time                = '06:00'
        Formats             = @('Html', 'Pdf')
        NetworkScan         = $true
        MailTo              = @()          # leer = Reporting.MailTo
        EventDays           = 7            # Ereignisprotokoll: Tage zurück
    }

    # -------------------------------------------------------------------------
    # Worker-Verteilung (Install-DUWorker / Publish-DUWorkerPackage)
    # Der Worker wird dauerhaft auf den Clients installiert und läuft dort per
    # geplantem Task selbstständig - auch ohne WinRM/Push vom Server.
    # -------------------------------------------------------------------------
    Deployment = @{
        Schedule = @{
            Enabled            = $true
            Mode               = 'Install'       # Install oder Scan
            DaysOfWeek         = @('Wednesday')  # Monday..Sunday
            Time               = '12:00'
            RandomDelayMinutes = 60              # verteilt die Last auf Internetleitung/Netz
        }
        ResultShare  = ''   # z. B. '\\SRV01\DomainUpdate$\Results'  (Domänencomputer: Ändern)
        PackageShare = ''   # z. B. '\\SRV01\DomainUpdate$\Client'   (Domänencomputer: Lesen)
        AutoUpgradeWorker = $true   # bei jedem Scan/Update installierte Worker auf die aktuelle Version bringen und das Client-Paket auf PackageShare aktuell halten
    }

    # -------------------------------------------------------------------------
    # Selbstaktualisierung aus GitHub (ab v5.6.0): neue Version suchen, anzeigen,
    # erst nach Genehmigung installieren (Hilfe > Nach neuer Version suchen,
    # Tool-Aktualisieren.cmd). Konfiguration und Daten werden nie überschrieben.
    # -------------------------------------------------------------------------
    SelfUpdate = @{
        Mode              = 'Ask'        # Ask = beim Start der Oberfläche prüfen und zur Genehmigung anzeigen, Notify = nur Hinweis im Protokoll, Off = nicht automatisch prüfen
        IntervalHours     = 24           # höchstens so oft automatisch nachsehen
        IncludePrerelease = $false       # auch Vorabversionen anbieten
        Repository        = ''           # leer = Projekt des Moduls auf GitHub (Besitzer/Name)
        Proxy             = ''           # leer = Vulnerability.Proxy bzw. direkt
    }

    # -------------------------------------------------------------------------
    # Loganalyse (ab v5.7.0): Ereignisprotokolle der Arbeitsstationen und Server
    # nach Regeln L01-L34 auswerten (Get-DULogRule zeigt alle Regeln). Nur lesen.
    # -------------------------------------------------------------------------
    LogAnalysis = @{
        Days       = 7       # Zeitraum in Tagen
        MaxEvents  = 500     # höchstens so viele Ereignisse je Regel, Computer und angefangener Woche (Anzahl dann mit "+")
        TopErrors  = 10      # häufigste Fehler ohne eigene Regel je Computer (0 = aus)
        TopYellow  = 50      # ab so vielen gleichen Fehlern in 7 Tagen Gelb
        MinLogDays = 7       # Protokolle, die weniger Tage zurückreichen, gelten als zu klein
        Disabled   = @()     # Regeln abschalten, z. B. @('L27', 'L14')
        Thresholds = @{}     # eigene Schwellen Gelb/Rot je 7 Tage, z. B. @{ L15 = @(50, 500) }
        Intrusion  = $true   # ab v5.9: Angriffsprüfung (Zugriffe aus dem Internet) bei Loganalyse und Sicherheitsampel mitlaufen lassen
        DhcpDns    = $true   # ab v5.9: Anmeldedaten der DHCP-Server für das DNS mitprüfen
        KnownAddresses = @() # eigene öffentliche IPv4-Adressen, die kein Angriff sind, z. B. @('203.0.113.10', '198.51.100.0/24')
    }
}
