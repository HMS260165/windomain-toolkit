<#
    DomainUpdate - grafische Oberfläche (WPF)
    Update-Server (Push):  Start-GUI.cmd        bzw. powershell.exe -ExecutionPolicy Bypass -File .\Show-DomainUpdateGui.ps1
    Standalone (lokal):    Start-GUI-Lokal.cmd  bzw. ... -File .\Show-DomainUpdateGui.ps1 -Local
#>
[CmdletBinding()]
param(
    [string]$ConfigPath,
    [switch]$Local
)

# Skriptordner robust ermitteln ($PSScriptRoot ist in manchen Startarten leer)
$scriptFile = if ($PSCommandPath) { $PSCommandPath } else { $MyInvocation.MyCommand.Path }
$scriptDir  = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $scriptFile }
if (-not $ConfigPath) { $ConfigPath = Join-Path $scriptDir 'DomainUpdate\Config\DomainUpdate.config.psd1' }

# WPF braucht einen STA-Thread, Updates brauchen Adminrechte -> ggf. passend neu starten
$isAdmin = (New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ([System.Threading.Thread]::CurrentThread.ApartmentState -ne 'STA' -or -not $isAdmin) {
    # Start über einen Fehlerfang: Startfehler (auch Syntaxfehler) landen in GUI-Startfehler.log und als Meldung
    $log = Join-Path $scriptDir 'GUI-Startfehler.log'
    $cmd = "try { & '$($scriptFile -replace "'", "''")' -ConfigPath '$($ConfigPath -replace "'", "''")'$(if ($Local) { ' -Local' }) } catch { `$m = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' ' + (`$_ | Out-String) + (`$_.ScriptStackTrace); Add-Content -Path '$($log -replace "'", "''")' -Value `$m -Encoding UTF8; Add-Type -AssemblyName PresentationFramework; [void][System.Windows.MessageBox]::Show(('DomainUpdate konnte nicht starten:' + [char]10 + [char]10 + `$_.Exception.Message + [char]10 + [char]10 + 'Details: $($log -replace "'", "''")'), 'WinDomain Toolkit', 'OK', 'Error') }"
    $argList = @('-STA', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-Command', "`"$($cmd -replace '"', '\"')`"")
    $sp = @{ FilePath = 'powershell.exe'; ArgumentList = $argList }
    if (-not $isAdmin) { $sp.Verb = 'RunAs' }
    Start-Process @sp
    return
}

$ErrorActionPreference = 'Stop'
# Startfehler sichtbar machen (statt nur kurz aufblitzendem Fenster): Logdatei + Meldung
trap {
    $m = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' ' + ($_ | Out-String) + $_.ScriptStackTrace
    try { Add-Content -Path (Join-Path $scriptDir 'GUI-Startfehler.log') -Value $m -Encoding UTF8 } catch { }
    try { Add-Type -AssemblyName PresentationFramework; [void][System.Windows.MessageBox]::Show("WinDomain Toolkit: Fehler`n`n$($_.Exception.Message)`n`nDetails: $(Join-Path $scriptDir 'GUI-Startfehler.log')", 'WinDomain Toolkit', 'OK', 'Error') } catch { }
    break
}
$modulePath = Join-Path $scriptDir 'DomainUpdate\DomainUpdate.psd1'
Import-Module $modulePath -Force
# Edition: Lokal-Update-Tool (Einzelplatz) arbeitet immer nur mit diesem Computer
$script:IsLokal = [bool](Get-DUEdition).IsLokal
if ($script:IsLokal) { $Local = [switch]$true }
# Bestehende Installation übernehmen (einmalig je Version, mit Sicherung; ändert keine Einstellungen)
$script:migSteps = @(try { Invoke-DUMigration } catch { "[WARN] Migration: $($_.Exception.Message)" })
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

if (-not ('DUGui34.ClientItem' -as [type])) {
    Add-Type -TypeDefinition @'
using System.ComponentModel;
namespace DUGui34 {
    public class Notify : INotifyPropertyChanged {
        public event PropertyChangedEventHandler PropertyChanged;
        protected void N(string p) { if (PropertyChanged != null) PropertyChanged(this, new PropertyChangedEventArgs(p)); }
    }
    public class ClientItem : Notify {
        bool _sel = true; string _online = "", _status = "", _info = "", _worker = "", _reboot = "", _activity = "";
        public bool Selected { get { return _sel; } set { _sel = value; N("Selected"); } }
        public string Name { get; set; }
        public string Target { get; set; }
        public string OS { get; set; }
        public string LastLogon { get; set; }
        public string Role { get; set; }
        public string Online { get { return _online; } set { _online = value; N("Online"); } }
        public string Status { get { return _status; } set { _status = value; N("Status"); } }
        public string Info { get { return _info; } set { _info = value; N("Info"); } }
        public string Worker { get { return _worker; } set { _worker = value; N("Worker"); } }
        public string Reboot { get { return _reboot; } set { _reboot = value; N("Reboot"); } }
        public string Activity { get { return _activity; } set { _activity = value; N("Activity"); } }
    }
    public class StatusRow {
        public string Name { get; set; }
        public string Type { get; set; }
        public string Id { get; set; }
        public int Total { get; set; }
        public int Pending { get; set; }
        public int Running { get; set; }
        public int Installed { get; set; }
        public int Failed { get; set; }
        public string State { get; set; }
        public string Detail { get; set; }
        public bool HasFailed { get { return Failed > 0; } }
        public bool AllDone { get { return Total > 0 && Installed == Total; } }
    }
    public class UpdateItem : Notify {
        bool _sel = true; string _result = "";
        public bool Selected { get { return _sel; } set { _sel = value; N("Selected"); } }
        public string Computer { get; set; }
        public string Target { get; set; }
        public string Type { get; set; }
        public string Name { get; set; }
        public string Id { get; set; }
        public string Version { get; set; }
        public string Available { get; set; }
        public string Severity { get; set; }
        public string CVEs { get; set; }
        public string Categories { get; set; }
        public string Key { get; set; }
        public string Priority { get; set; }
        public string EPSS { get; set; }
        public string VulnNote { get; set; }
        public string VulnText { get; set; }
        public string Result { get { return _result; } set { _result = value; N("Result"); } }
    }
    public class HistoryRow {
        public string ComputerName { get; set; }
        public string Target { get; set; }
        public string Date { get; set; }
        public string Source { get; set; }
        public string Title { get; set; }
        public string KB { get; set; }
        public string Operation { get; set; }
        public string Result { get; set; }
        public string HResult { get; set; }
    }
    public class RingRow {
        public string Name { get; set; }
        public string Enabled { get; set; }
        public string Target { get; set; }
        public string Schedule { get; set; }
        public string Window { get; set; }
        public string Reboot { get; set; }
        public string RequireRing { get; set; }
        public string LastRun { get; set; }
        public string LastResult { get; set; }
        public string Task { get; set; }
        public string NextRun { get; set; }
    }
    public class ComplianceRow {
        public string Computer { get; set; }
        public string Light { get; set; }
        public string Days { get; set; }
        public string LastUpToDate { get; set; }
        public string LastSeen { get; set; }
        public string LastStatus { get; set; }
        public string Pending { get; set; }
        public string PendingP1 { get; set; }
        public string Reboot { get; set; }
        public string OSBuild { get; set; }
    }
    public class MacRow : Notify {
        bool _sel = false;
        public bool Selected { get { return _sel; } set { _sel = value; N("Selected"); } }
        public string ComputerName { get; set; }
        public string Mac { get; set; }
        public string IP { get; set; }
        public int Prefix { get; set; }
        public string Source { get; set; }
        public string Updated { get; set; }
        public string Note { get; set; }
    }
    public class BlockRow {
        public string Id { get; set; }
        public string Type { get; set; }
        public string Name { get; set; }
        public string Reason { get; set; }
        public string BlockedAt { get; set; }
    }
}
'@
}

[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="WinDomain Toolkit" Height="860" Width="1320" MinWidth="1000" MinHeight="600" WindowStartupLocation="CenterScreen" FontFamily="Segoe UI" FontSize="13" Background="#F3F5F8">
  <Window.Resources>
    <Style x:Key="StatusCell" TargetType="Border">
      <Setter Property="CornerRadius" Value="3"/><Setter Property="Padding" Value="6,1"/><Setter Property="Margin" Value="1"/>
    </Style>
    <Style TargetType="Button">
      <Setter Property="Padding" Value="10,3"/><Setter Property="Margin" Value="0,0,6,4"/><Setter Property="MinHeight" Value="26"/>
    </Style>
    <Style x:Key="Primary" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
      <Setter Property="Background" Value="#2B579A"/><Setter Property="Foreground" Value="White"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="BorderBrush" Value="#1E3F70"/>
    </Style>
    <Style TargetType="DataGrid">
      <Setter Property="Background" Value="White"/><Setter Property="BorderBrush" Value="#D0D7E2"/><Setter Property="RowHeaderWidth" Value="0"/>
      <Setter Property="GridLinesVisibility" Value="Horizontal"/><Setter Property="HorizontalGridLinesBrush" Value="#E6EAF0"/><Setter Property="AlternatingRowBackground" Value="#F8FAFC"/>
    </Style>
    <Style TargetType="GroupBox">
      <Setter Property="Padding" Value="6,4"/><Setter Property="Margin" Value="0,6,0,0"/><Setter Property="BorderBrush" Value="#D0D7E2"/>
    </Style>
  </Window.Resources>
  <Grid>
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="5"/><RowDefinition Height="150"/><RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>

    <Menu Name="MainMenu" Grid.Row="0" Background="White" Padding="6,4" FontSize="14" BorderBrush="#D0D7E2" BorderThickness="0,0,0,1">
      <MenuItem Header="_Datei">
        <MenuItem Name="BtnEditConfig" Header="Konfiguration bearbeiten"/>
        <MenuItem Name="MnuPickConfig" Header="Andere Konfiguration wählen …"/>
        <Separator/>
        <MenuItem Name="BtnReport" Header="Letzten Report öffnen" IsEnabled="False"/>
        <MenuItem Name="BtnFolder" Header="Report-Ordner öffnen" IsEnabled="False"/>
        <MenuItem Name="MnuReports" Header="Alle Reports (Ordner)"/>
        <Separator/>
        <MenuItem Name="MnuExit" Header="Beenden"/>
      </MenuItem>
      <MenuItem Name="MnuTopComputer" Header="_Computer">
        <MenuItem Name="BtnLocal" Header="Diesen Computer hinzufügen"/>
        <MenuItem Name="BtnManual" Header="Rechner hinzufügen …"/>
        <Separator/>
        <MenuItem Name="BtnPing" Header="Erreichbarkeit prüfen"/>
        <MenuItem Name="ChkAutoPing" Header="Erreichbarkeit alle 5 Minuten prüfen" IsCheckable="True"/>
        <MenuItem Name="BtnActivity" Header="Läuft gerade eine Installation?"/>
        <Separator/>
        <MenuItem Name="GrpPower" Header="Neustart / Herunterfahren">
          <MenuItem Name="MnuRestartNow" Header="Angehakte jetzt neu starten …"/>
          <MenuItem Name="MnuShutdownNow" Header="Angehakte jetzt herunterfahren …"/>
          <Separator/>
          <MenuItem Name="BtnRbSet" Header="Neustart/Herunterfahren planen (Termin + Wiederholung unten)"/>
          <MenuItem Name="BtnRbGet" Header="Geplante Neustarts anzeigen"/>
          <MenuItem Name="BtnRbClear" Header="Geplante oder wartende Neustarts abbrechen"/>
        </MenuItem>
        <MenuItem Name="GrpWol" Header="Aufwecken (Wake-on-LAN)">
          <MenuItem Name="MnuWol" Header="Angehakte aufwecken"/>
          <MenuItem Name="MnuMacTable" Header="MAC-Tabelle bearbeiten …"/>
        </MenuItem>
        <MenuItem Name="GrpSys" Header="Systemdetails und Inventar">
          <MenuItem Name="MnuSysInfo" Header="Systemdetails des markierten Computers (Doppelklick)"/>
          <MenuItem Name="MnuSysCollect" Header="Systemdetails + Inventar der Angehakten erfassen"/>
          <MenuItem Name="MnuSysReport" Header="Systembericht (HTML) der Angehakten"/>
          <MenuItem Name="MnuSysExport" Header="Systemdetails exportieren (einer / angehakte / alle) …"/>
        </MenuItem>
      </MenuItem>
      <MenuItem Name="MnuTopUpdates" Header="_Updates und Software">
        <MenuItem Name="MnuVulnOverview" Header="Offene Updates nach Dringlichkeit (KEV/EPSS, alle Computer) …"/>
        <MenuItem Name="MnuHistory" Header="Update-Verlauf der gewählten Computer"/>
        <MenuItem Name="MnuApprovals" Header="Freigaben: Funktionsupdates (z. B. Windows 11 26H2) und neue Hauptversionen …"/>
        <Separator/>
        <MenuItem Name="MnuBlockKB" Header="Update / Paket zentral sperren …"/>
        <MenuItem Name="MnuUninstallKB" Header="Update (KB) deinstallieren …"/>
        <MenuItem Name="MnuResetCache" Header="Reparatur: Update-Cache leeren"/>
        <MenuItem Name="MnuWuHealth" Header="Windows Update prüfen und reparieren (Dienste, Cache, DISM/SFC, winget) …" Visibility="Collapsed"/>
        <MenuItem Name="MnuLSchedule" Header="Automatisches Update (Zeitplan, optional mit Treibern) …" Visibility="Collapsed"/>
        <Separator/>
        <MenuItem Name="MnuSwInstall" Header="Software auf Angehakten installieren …"/>
        <MenuItem Name="MnuSwUninstall" Header="Software auf Angehakten deinstallieren …"/>
        <MenuItem Name="MnuSwInventory" Header="Software-Inventar aller erfassten Computer"/>
        <MenuItem Name="MnuDrivers" Header="Treiber und BIOS der Angehakten (Dell: suchen/installieren) …"/>
        <Separator/>
        <MenuItem Name="GrpVuln" Header="Schwachstellen-Daten">
          <MenuItem Name="MnuKev" Header="KEV-Katalog jetzt aktualisieren"/>
          <MenuItem Name="MnuVulnInfo" Header="Was bedeuten P1 bis P4?"/>
        </MenuItem>
      </MenuItem>
      <MenuItem Name="MnuTopUsers" Header="_Benutzer">
        <MenuItem Name="MnuLUsers" Header="Lokale Benutzer und Administratoren …" Visibility="Collapsed"/>
        <MenuItem Name="MnuUsers" Header="Benutzer verwalten (anlegen, kopieren, löschen, Kennwort) …"/>
        <MenuItem Name="MnuGroups" Header="Gruppen verwalten (anlegen, kopieren, Mitglieder) …"/>
        <MenuItem Name="MnuInactive" Header="Inaktive Konten (Vorschlagsliste) …"/>
        <Separator/>
        <MenuItem Name="MnuHomeShare" Header="Freigabe für persönliche Laufwerke einrichten …"/>
        <MenuItem Name="MnuRedirect" Header="Ordnerumleitung einrichten / anzeigen …"/>
      </MenuItem>
      <MenuItem Name="MnuTopPolicy" Header="_Richtlinien">
        <MenuItem Name="MnuLPwd" Header="Kennwort- und Sperrrichtlinie dieses Computers …" Visibility="Collapsed"/>
        <MenuItem Name="MnuLBaseline" Header="Sicherheitsvorlagen lokal: Defender, Microsoft 365, Edge, Chrome …" Visibility="Collapsed"/>
        <MenuItem Name="MnuGpo" Header="Gruppenrichtlinien anzeigen und verwalten …"/>
        <MenuItem Name="MnuPwd" Header="Kennwortrichtlinie prüfen und setzen …"/>
        <MenuItem Name="MnuDrives" Header="Laufwerkszuordnungen: Bestand, ändern, neu …"/>
        <MenuItem Name="MnuPrinterMaps" Header="Druckerzuweisungen: Bestand, ändern, neu …"/>
        <MenuItem Name="MnuGpoBaseline" Header="Sicherheitsvorlagen: Defender, Microsoft 365, Edge, Chrome …"/>
        <Separator/>
        <MenuItem Name="MnuPolicyReport" Header="Richtlinienbericht (HTML/PDF/CSV)"/>
        <MenuItem Name="MnuGpoBackups" Header="GPO-Sicherungen / Wiederherstellen …"/>
      </MenuItem>
      <MenuItem Name="MnuTopPrinters" Header="Dr_ucker">
        <MenuItem Name="MnuLPrinters" Header="Drucker dieses Computers (Status, Warteschlange, Treiber) …" Visibility="Collapsed"/>
        <MenuItem Name="MnuPrinters" Header="Drucker verwalten (anlegen, freigeben, Treiber) …"/>
        <MenuItem Name="MnuPrinterReport" Header="Druckerbericht (HTML/PDF/CSV)"/>
        <Separator/>
        <MenuItem Name="MnuPrnHealth" Header="Druckerhygiene prüfen (Benennung, AD, Nutzung, Treiber, Firmware, Lücken) …"/>
        <MenuItem Name="MnuPrnHealthLast" Header="Druckerhygiene: letzte Prüfung anzeigen …"/>
        <MenuItem Name="MnuPrnHealthReport" Header="Druckerhygiene: Bericht (HTML/PDF/CSV)"/>
      </MenuItem>
      <MenuItem Name="MnuTopNet" Header="_Netzwerk">
        <MenuItem Name="MnuNetMap" Header="Netzwerkplan (grafisch) …"/>
        <MenuItem Name="MnuDdScan" Header="Netzwerk &amp; Domäne erfassen (inkl. Netzwerkscan)"/>
        <MenuItem Name="MnuDdOpen" Header="Dokumentation Netzwerk &amp; Domäne öffnen"/>
        <MenuItem Name="MnuDdExport" Header="Dokumentation exportieren (HTML/PDF/CSV) …"/>
        <MenuItem Name="MnuDocSchedule" Header="Dokumentation zeitgesteuert (monatlich per Mail) …"/>
        <Separator/>
        <MenuItem Name="MnuNetDev" Header="Netzwerkgeräte und Fernwartung prüfen (Switch, Router, Firewall, NAS, iDRAC/iLO) …"/>
        <MenuItem Name="MnuNetDevLast" Header="Netzwerkgeräte: letzte Prüfung anzeigen …"/>
        <MenuItem Name="MnuNetDevReport" Header="Netzwerkgeräte: Bericht (HTML/PDF/CSV)"/>
        <Separator/>
        <MenuItem Name="MnuOui" Header="MAC-Herstellerliste aktualisieren (IEEE)"/>
      </MenuItem>
      <MenuItem Name="MnuTopCheck" Header="_Prüfen und Überwachen">
        <MenuItem Name="GrpAd" Header="Active Directory">
          <MenuItem Name="MnuAdHealth" Header="AD prüfen (Ampel, Best Practices, Korrekturen) …"/>
          <MenuItem Name="MnuAdHealthLast" Header="Letzte Prüfung anzeigen …"/>
          <MenuItem Name="MnuAdHealthReport" Header="Bericht (HTML/PDF/CSV)"/>
        </MenuItem>
        <MenuItem Name="GrpDev" Header="Arbeitsstationen und Server">
          <MenuItem Name="MnuDevHealth" Header="Geräte prüfen (angehakte, sonst alle) …"/>
          <MenuItem Name="MnuDevHealthLast" Header="Letzte Prüfung anzeigen …"/>
          <MenuItem Name="MnuDevHealthReport" Header="Bericht (HTML/PDF/CSV)"/>
        </MenuItem>
        <MenuItem Name="GrpSecLight" Header="Sicherheitsampel, Lizenzen und Ereignisse">
          <MenuItem Name="MnuSecurity" Header="Anzeigen (alle Rechner)"/>
          <MenuItem Name="MnuSecRefresh" Header="Angehakte neu erfassen"/>
          <MenuItem Name="MnuSecExport" Header="Bericht exportieren (HTML/PDF/CSV)"/>
        </MenuItem>
        <MenuItem Name="MnuShares" Header="Freigaben-Rechte (Jeder / alle Benutzer mit Schreibrechten) …"/>
        <Separator/>
        <MenuItem Name="MnuCerts" Header="Ablaufende Zertifikate …"/>
        <MenuItem Name="MnuBackup" Header="Datensicherung (Windows Server-Sicherung, Veeam, Schattenkopien) …"/>
        <MenuItem Name="MnuAdBackup" Header="AD-Kopie: regelmäßig sichern ohne Windows-Sicherung …"/>
        <MenuItem Name="MnuAdRestore" Header="AD-Kopie: einzelne Dinge zurückholen …"/>
        <MenuItem Name="GrpLog" Header="Loganalyse (Ereignisprotokolle)">
          <MenuItem Name="MnuLogAnalysis" Header="Analysieren (angehakte oder alle Computer) …"/>
          <MenuItem Name="MnuLogLast" Header="Letztes Ergebnis anzeigen"/>
          <MenuItem Name="MnuLogSearch" Header="Ereignisse suchen …"/>
          <MenuItem Name="MnuLogReport" Header="Bericht (HTML/CSV)"/>
        </MenuItem>
        <MenuItem Name="MnuIntrusion" Header="Angriffsprüfung: Zugriffe aus dem Internet …"/>
        <MenuItem Name="MnuDhcpDns" Header="DHCP-Server und DNS: Anmeldedaten prüfen …"/>
        <MenuItem Name="MnuMonReport" Header="Überwachungsbericht: Updates, Zertifikate, Datensicherung …"/>
        <Separator/>
        <MenuItem Name="MnuSecMonthly" Header="Monatlicher Sicherheitsbericht (alle Bereiche): jetzt erstellen …"/>
        <MenuItem Name="MnuSecSchedule" Header="Monatlicher Sicherheitsbericht: automatisch per Mail einrichten …"/>
      </MenuItem>
      <MenuItem Name="MnuTopSec" Header="S_icherheit">
        <MenuItem Name="MnuLaps" Header="Lokales Admin-Konto WS_Admin per Windows LAPS einrichten …"/>
        <MenuItem Name="MnuLapsStatus" Header="LAPS: Stand aller Computer / Kennwort anzeigen …"/>
        <MenuItem Name="MnuLocalAdmin" Header="Notlösung ohne LAPS: lokales Konto WS_Admin anlegen …"/>
        <Separator/>
        <MenuItem Name="MnuGmsa" Header="Dienstkonto (gMSA) einrichten …"/>
        <MenuItem Name="MnuSign" Header="Skripte signieren (für AllSigned)"/>
        <MenuItem Name="MnuHttps" Header="WinRM über HTTPS auf gewählten einrichten"/>
      </MenuItem>
      <MenuItem Name="MnuTopSetup" Header="_Einrichtung">
        <MenuItem Name="GrpWorker" Header="Worker (Update-Agent)">
          <MenuItem Name="MnuClientCheck" Header="Clients prüfen und reparieren (angehakte, sonst alle) …"/>
          <MenuItem Name="MnuClientCheckLast" Header="Letzte Clientprüfung anzeigen …"/>
          <Separator/>
          <MenuItem Name="BtnWDeploy" Header="Worker verteilen / aktualisieren"/>
          <MenuItem Name="BtnWStatus" Header="Worker-Status abfragen"/>
          <MenuItem Name="BtnWRemove" Header="Worker entfernen"/>
          <Separator/>
          <MenuItem Name="MnuWorkerGpo" Header="Automatisch per Gruppenrichtlinie verteilen (ohne WinRM, repariert sich täglich) …"/>
          <MenuItem Name="BtnWPublish" Header="Ohne WinRM: Paket auf Freigabe legen"/>
          <MenuItem Name="BtnWImport" Header="Ohne WinRM: Ergebnisse von Freigabe lesen"/>
        </MenuItem>
        <MenuItem Name="GrpWinRM" Header="WinRM (Fernverwaltung)">
          <MenuItem Name="BtnRGpo" Header="GPO für gewählte OU anlegen"/>
          <MenuItem Name="BtnRRemote" Header="Auf gewählten sofort aktivieren (DCOM)"/>
          <MenuItem Name="BtnRLocal" Header="Auf diesem Rechner aktivieren"/>
          <MenuItem Name="MnuMgmtIP" Header="Erlaubte Server-IPs …"/>
        </MenuItem>
        <MenuItem Name="GrpCache" Header="Server-Cache (Downloads)">
          <MenuItem Name="MnuCacheInit" Header="Einrichten (Ordner + Freigabe)"/>
          <MenuItem Name="MnuCacheStatus" Header="Inhalt anzeigen"/>
          <MenuItem Name="MnuCacheOpen" Header="Ordner öffnen"/>
        </MenuItem>
        <MenuItem Name="GrpRsat" Header="RSAT-Tools (AD, GPO, DHCP, DNS)">
          <MenuItem Name="MnuRsatLocal" Header="Auf diesem Rechner installieren"/>
          <MenuItem Name="MnuRsatRemote" Header="Auf angehakten Admin-Clients installieren"/>
        </MenuItem>
        <Separator/>
        <MenuItem Name="MnuForeign" Header="Rechner außerhalb der Domäne / per IP zulassen (Zugangsdaten) …"/>
        <MenuItem Name="MnuForeignList" Header="Gespeicherte Zugangsdaten anzeigen / entfernen …"/>
        <MenuItem Name="MnuSetupFolder" Header="Notfall-Einrichtung für den Rechner (Ordner Tools öffnen)"/>
      </MenuItem>
      <MenuItem Header="_Hilfe">
        <MenuItem Name="MnuReadme" Header="Anleitung (README) öffnen"/>
        <MenuItem Name="MnuMenuMap" Header="Wo finde ich was? (Menüs und CMD-Ordner)"/>
        <Separator/>
        <MenuItem Name="MnuSelfUpdate" Header="Nach neuer Version suchen (GitHub) …"/>
        <MenuItem Name="MnuSelfUpdateUndo" Header="Letzte Aktualisierung des Tools rückgängig machen …"/>
        <Separator/>
        <MenuItem Name="MnuAbout" Header="Über WinDomain Toolkit …"/>
      </MenuItem>
    </Menu>

    <Border Grid.Row="1" Background="#2B579A" Padding="12,6">
      <DockPanel>
        <TextBlock Name="TxtConfigShow" DockPanel.Dock="Right" Foreground="#C9D6EA" VerticalAlignment="Center" FontSize="11"/>
        <TextBlock Foreground="White" FontSize="13" VerticalAlignment="Center">
          <Run Text="WinDomain Toolkit" FontWeight="Bold" FontSize="15"/><Run Name="RunSteps" Text="     ① Computer laden   →   ② Scannen   →   ③ Auswahl installieren   →   ④ Status prüfen" Foreground="#DCE6F5"/>
        </TextBlock>
      </DockPanel>
    </Border>
    <TextBox Name="TxtConfig" Visibility="Collapsed"/>
    <TextBox Name="TxtMgmtIP" Visibility="Collapsed"/>

    <TabControl Name="Tabs" Grid.Row="2" Margin="8,8,8,0">
      <!-- ============================ Tab 1: Computer ============================ -->
      <TabItem Header="  ① Computer  ">
        <Grid Margin="6">
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
          <DockPanel Name="PnlOU" Grid.Row="0" Margin="0,0,0,6">
            <TextBlock Text="OU:" VerticalAlignment="Center" Margin="0,0,6,0"/>
            <Button Name="BtnLoad" DockPanel.Dock="Right" Content="Laden" Style="{StaticResource Primary}" Margin="6,0,0,0" Width="80"/>
            <ComboBox Name="CmbKind" DockPanel.Dock="Right" Width="180" Margin="6,0,0,0" SelectedIndex="0" ToolTip="Welche Computer aus der OU geladen werden">
              <ComboBoxItem Content="Nur Arbeitsstationen" Tag="Workstations"/><ComboBoxItem Content="Nur Server" Tag="Servers"/><ComboBoxItem Content="Arbeitsstationen + Server" Tag="All"/>
            </ComboBox>
            <ComboBox Name="CmbOU" IsEditable="True" Padding="3"/>
          </DockPanel>
          <DataGrid Name="GridClients" Grid.Row="1" AutoGenerateColumns="False" CanUserAddRows="False" HeadersVisibility="Column" SelectionMode="Extended">
            <DataGrid.Columns>
              <DataGridCheckBoxColumn Header="✓" Binding="{Binding Selected, Mode=TwoWay, UpdateSourceTrigger=PropertyChanged}" Width="32"/>
              <DataGridTextColumn Header="Computer" Binding="{Binding Name}" IsReadOnly="True" Width="125"/>
              <DataGridTextColumn Header="Rolle" Binding="{Binding Role}" IsReadOnly="True" Width="55"/>
              <DataGridTextColumn Header="Betriebssystem" Binding="{Binding OS}" IsReadOnly="True" Width="165"/>
              <DataGridTextColumn Header="Erreichbar" Binding="{Binding Online}" IsReadOnly="True" Width="75"/>
              <DataGridTemplateColumn Header="Status" Width="100" SortMemberPath="Status">
                <DataGridTemplateColumn.CellTemplate>
                  <DataTemplate>
                    <Border Name="B" Style="{StaticResource StatusCell}"><TextBlock Text="{Binding Status}" FontWeight="SemiBold"/></Border>
                    <DataTemplate.Triggers>
                      <DataTrigger Binding="{Binding Status}" Value="Erfolgreich"><Setter TargetName="B" Property="Background" Value="#C8E6C9"/></DataTrigger>
                      <DataTrigger Binding="{Binding Status}" Value="Teilweise"><Setter TargetName="B" Property="Background" Value="#FFE082"/></DataTrigger>
                      <DataTrigger Binding="{Binding Status}" Value="Fehler"><Setter TargetName="B" Property="Background" Value="#EF9A9A"/></DataTrigger>
                      <DataTrigger Binding="{Binding Status}" Value="Offline"><Setter TargetName="B" Property="Background" Value="#E0E0E0"/></DataTrigger>
                      <DataTrigger Binding="{Binding Status}" Value="Läuft …"><Setter TargetName="B" Property="Background" Value="#BBDEFB"/></DataTrigger>
                      <DataTrigger Binding="{Binding Status}" Value="Beschäftigt"><Setter TargetName="B" Property="Background" Value="#FFCC80"/></DataTrigger>
                    </DataTemplate.Triggers>
                  </DataTemplate>
                </DataGridTemplateColumn.CellTemplate>
              </DataGridTemplateColumn>
              <DataGridTextColumn Header="Ergebnis / Fortschritt" Binding="{Binding Info}" IsReadOnly="True" Width="*"/>
              <DataGridTextColumn Header="Aktivität" Binding="{Binding Activity}" IsReadOnly="True" Width="150"/>
              <DataGridTextColumn Header="Neustart" Binding="{Binding Reboot}" IsReadOnly="True" Width="170"/>
              <DataGridTextColumn Header="Worker" Binding="{Binding Worker}" IsReadOnly="True" Width="150"/>
              <DataGridTextColumn Header="Letzte Anmeldung" Binding="{Binding LastLogon}" IsReadOnly="True" Width="115"/>
            </DataGrid.Columns>
          </DataGrid>
          <Grid Grid.Row="2" Margin="0,6,0,0">
            <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
            <StackPanel Grid.Column="0">
              <StackPanel Orientation="Horizontal">
                <TextBlock Text="Auswahl:" VerticalAlignment="Center" Width="75" FontWeight="SemiBold"/>
                <Button Name="BtnAll" Content="Alle"/><Button Name="BtnNone" Content="Keine"/><Button Name="BtnOnline" Content="Nur erreichbare" Margin="0,0,20,0"/>
                <TextBlock Text="Umfang:" VerticalAlignment="Center" Margin="0,0,6,0" FontWeight="SemiBold"/>
                <CheckBox Name="ChkWU" Content="Windows Update" IsChecked="True" VerticalAlignment="Center" Margin="0,0,12,0"/>
                <CheckBox Name="ChkWinget" Content="winget (Third-Party)" IsChecked="True" VerticalAlignment="Center" Margin="0,0,12,0"/>
                <CheckBox Name="ChkDrivers" Content="Treiber" VerticalAlignment="Center" Margin="0,0,12,0" Visibility="Collapsed" ToolTip="Treiber aus Windows Update mit anbieten und installieren"/>
                <CheckBox Name="ChkWol" Content="Ausgeschaltete wecken (WoL)" VerticalAlignment="Center" Margin="0,0,12,0" ToolTip="Nicht erreichbare Computer vor dem Lauf per Wake-on-LAN wecken und warten"/>
                <CheckBox Name="ChkCache" Content="über Server-Cache" IsChecked="True" VerticalAlignment="Center" ToolTip="Der Server lädt jedes Update einmal, die Clients holen es von seiner Freigabe. Fehlt etwas, lädt der Client selbst aus dem Internet."/>
              </StackPanel>
              <WrapPanel Orientation="Horizontal" Margin="0,6,0,0">
                <TextBlock Text="Neustart:" VerticalAlignment="Center" Width="75" FontWeight="SemiBold"/>
                <ComboBox Name="CmbReboot" Width="105" SelectedIndex="0" ToolTip="None = nie, IfRequired = nur wenn nötig, Force = immer">
                  <ComboBoxItem Content="None"/><ComboBoxItem Content="IfRequired"/><ComboBoxItem Content="Force"/>
                </ComboBox>
                <CheckBox Name="ChkRebootSrv" Content="auch Server" VerticalAlignment="Center" Margin="8,0,16,0" ToolTip="Ohne Häkchen werden Server nie automatisch neu gestartet, nur gemeldet"/>
                <CheckBox Name="ChkRebootAtRun" Content="erst zum Termin:" VerticalAlignment="Center" Margin="0,0,6,0" ToolTip="Neustart nach dem Update nicht sofort, sondern zum Termin (gilt auch für 'Neustart > planen')"/>
                <DatePicker Name="DpReboot" Width="115" Margin="0,0,4,0" ToolTip="Leer = heute bzw. morgen, falls die Uhrzeit schon vorbei ist"/>
                <TextBox Name="TxtRebootTime" Width="50" Padding="3" Text="22:00" Margin="0,0,10,0" VerticalContentAlignment="Center" ToolTip="Uhrzeit (HH:mm)"/>
                <TextBlock Text="Vorwarnung" VerticalAlignment="Center" Margin="0,0,4,0"/>
                <TextBox Name="TxtRebootWarn" Width="32" Padding="3" Text="15" VerticalContentAlignment="Center"/>
                <TextBlock Text="Min." VerticalAlignment="Center" Margin="4,0,10,0"/>
                <CheckBox Name="ChkRebootOnlyReq" Content="nur wenn nötig" IsChecked="True" VerticalAlignment="Center" Margin="0,0,10,0" ToolTip="Zum Termin nur neu starten, wenn ein Neustart aussteht"/>
                <ComboBox Name="CmbRbRepeat" Width="100" SelectedIndex="0" Margin="0,0,4,0" ToolTip="Gilt für 'Neustart > planen': einmalig, täglich oder wöchentlich (am Wochentag des Datums)">
                  <ComboBoxItem Content="einmalig" Tag="Once"/><ComboBoxItem Content="täglich" Tag="Daily"/><ComboBoxItem Content="wöchentlich" Tag="Weekly"/>
                </ComboBox>
                <ComboBox Name="CmbRbAction" Width="120" SelectedIndex="0" ToolTip="Gilt für 'Neustart > planen'">
                  <ComboBoxItem Content="Neustart" Tag="Restart"/><ComboBoxItem Content="Herunterfahren" Tag="Shutdown"/>
                </ComboBox>
              </WrapPanel>
            </StackPanel>
            <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
              <Button Name="BtnScan" Content="② Scannen (was fehlt?)" Style="{StaticResource Primary}" MinHeight="34"/>
              <Button Name="BtnInstall" Content="Alles installieren" MinHeight="34"/>
              <Button Name="BtnCancel" Content="Abbrechen" IsEnabled="False" MinHeight="34" Margin="0"/>
            </StackPanel>
          </Grid>
        </Grid>
      </TabItem>

      <!-- ===================== Tab 2: Ausstehende Updates ===================== -->
      <TabItem Name="TabPending" Header="  ② Ausstehende Updates – Auswahl  ">
        <Grid Margin="6">
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
          <StackPanel Grid.Row="0" Margin="0,0,0,6">
            <DockPanel LastChildFill="False">
              <TextBlock Text="Filter:" VerticalAlignment="Center" Margin="0,0,4,0"/>
              <TextBox Name="TxtFilter" Width="220" Padding="3" Margin="0,0,8,0" ToolTip="Sucht in Computer, Name, KB/Id, CVE"/>
              <ComboBox Name="CmbType" Width="130" SelectedIndex="0" Margin="0,0,8,0">
                <ComboBoxItem Content="Alle Typen"/><ComboBoxItem Content="WindowsUpdate"/><ComboBoxItem Content="Winget"/><ComboBoxItem Content="Chocolatey"/>
              </ComboBox>
              <ComboBox Name="CmbPrio" Width="140" SelectedIndex="0" Margin="0,0,16,0" ToolTip="Nach Priorität (KEV/EPSS/Schweregrad) filtern">
                <ComboBoxItem Content="Alle Prioritäten"/><ComboBoxItem Content="P1 Sofort"/><ComboBoxItem Content="P1 + P2"/><ComboBoxItem Content="P1 bis P3"/>
              </ComboBox>
              <TextBlock Text="Gruppieren:" VerticalAlignment="Center" Margin="0,0,4,0"/>
              <ComboBox Name="CmbGroup" Width="125" SelectedIndex="0">
                <ComboBoxItem Content="keine"/><ComboBoxItem Content="nach Computer"/><ComboBoxItem Content="nach Software"/><ComboBoxItem Content="nach Priorität"/>
              </ComboBox>
              <TextBlock Name="TxtPCount" DockPanel.Dock="Right" VerticalAlignment="Center" FontWeight="SemiBold"/>
            </DockPanel>
            <StackPanel Orientation="Horizontal" Margin="0,6,0,0">
              <TextBlock Text="Anhaken:" VerticalAlignment="Center" Margin="0,0,6,0" FontWeight="SemiBold"/>
              <Button Name="BtnPAll" Content="Alle (sichtbaren)"/>
              <Button Name="BtnPNone" Content="Keine"/>
              <Button Name="BtnPPrio" Content="Nur P1 + P2" ToolTip="Nur aktiv ausgenutzte (KEV) und hoch priorisierte Updates"/>
              <Button Name="BtnPSec" Content="Nur Sicherheit / Kritisch"/>
              <Button Name="BtnPRowsOn" Content="Markierte an" ToolTip="Markierte Zeilen anhaken"/>
              <Button Name="BtnPRowsOff" Content="Markierte aus" Margin="0,0,20,0" ToolTip="Markierte Zeilen abhaken"/>
              <Button Name="BtnPBlock" Content="Markierte sperren …" ToolTip="Markierte Updates/Pakete zentral sperren: werden dann nirgends mehr installiert"/>
            </StackPanel>
          </StackPanel>
          <DataGrid Name="GridPending" Grid.Row="1" AutoGenerateColumns="False" CanUserAddRows="False" HeadersVisibility="Column"
                    GridLinesVisibility="Horizontal" AlternatingRowBackground="#F5F7FA" SelectionMode="Extended">
            <DataGrid.GroupStyle>
              <GroupStyle>
                <GroupStyle.ContainerStyle>
                  <Style TargetType="GroupItem">
                    <Setter Property="Template"><Setter.Value>
                      <ControlTemplate TargetType="GroupItem">
                        <Expander IsExpanded="True" Background="#E3EAF4">
                          <Expander.Header>
                            <TextBlock><Run Text="{Binding Name, Mode=OneWay}" FontWeight="Bold"/><Run Text="   "/><Run Text="{Binding ItemCount, Mode=OneWay}" Foreground="#555"/><Run Text=" Einträge" Foreground="#555"/></TextBlock>
                          </Expander.Header>
                          <ItemsPresenter/>
                        </Expander>
                      </ControlTemplate>
                    </Setter.Value></Setter>
                  </Style>
                </GroupStyle.ContainerStyle>
              </GroupStyle>
            </DataGrid.GroupStyle>
            <DataGrid.Columns>
              <DataGridCheckBoxColumn Header="Inst." Binding="{Binding Selected, Mode=TwoWay, UpdateSourceTrigger=PropertyChanged}" Width="40"/>
              <DataGridTemplateColumn Header="Priorität" Width="85" SortMemberPath="Priority">
                <DataGridTemplateColumn.CellTemplate>
                  <DataTemplate>
                    <Border Name="P" Style="{StaticResource StatusCell}" ToolTip="{Binding VulnNote}"><TextBlock Text="{Binding Priority}" FontWeight="SemiBold"/></Border>
                    <DataTemplate.Triggers>
                      <DataTrigger Binding="{Binding Priority}" Value="P1 Sofort"><Setter TargetName="P" Property="Background" Value="#E57373"/></DataTrigger>
                      <DataTrigger Binding="{Binding Priority}" Value="P2 Hoch"><Setter TargetName="P" Property="Background" Value="#FFB74D"/></DataTrigger>
                      <DataTrigger Binding="{Binding Priority}" Value="P3 Mittel"><Setter TargetName="P" Property="Background" Value="#FFF176"/></DataTrigger>
                    </DataTemplate.Triggers>
                  </DataTemplate>
                </DataGridTemplateColumn.CellTemplate>
              </DataGridTemplateColumn>
              <DataGridTextColumn Header="Computer" Binding="{Binding Computer}" IsReadOnly="True" Width="120"/>
              <DataGridTextColumn Header="Typ" Binding="{Binding Type}" IsReadOnly="True" Width="105"/>
              <DataGridTextColumn Header="Update / Paket" Binding="{Binding Name}" IsReadOnly="True" Width="*"/>
              <DataGridTextColumn Header="KB / Id" Binding="{Binding Id}" IsReadOnly="True" Width="150"/>
              <DataGridTextColumn Header="Installiert" Binding="{Binding Version}" IsReadOnly="True" Width="85"/>
              <DataGridTextColumn Header="Neu" Binding="{Binding Available}" IsReadOnly="True" Width="85"/>
              <DataGridTemplateColumn Header="Schweregrad" Width="95" SortMemberPath="Severity">
                <DataGridTemplateColumn.CellTemplate>
                  <DataTemplate>
                    <Border Name="S" Style="{StaticResource StatusCell}"><TextBlock Text="{Binding Severity}"/></Border>
                    <DataTemplate.Triggers>
                      <DataTrigger Binding="{Binding Severity}" Value="Critical"><Setter TargetName="S" Property="Background" Value="#EF9A9A"/></DataTrigger>
                      <DataTrigger Binding="{Binding Severity}" Value="Important"><Setter TargetName="S" Property="Background" Value="#FFCC80"/></DataTrigger>
                      <DataTrigger Binding="{Binding Severity}" Value="Moderate"><Setter TargetName="S" Property="Background" Value="#FFF59D"/></DataTrigger>
                    </DataTemplate.Triggers>
                  </DataTemplate>
                </DataGridTemplateColumn.CellTemplate>
              </DataGridTemplateColumn>
              <DataGridTextColumn Header="EPSS" Binding="{Binding EPSS}" IsReadOnly="True" Width="55"/>
              <DataGridTextColumn Header="CVEs / KEV" Binding="{Binding VulnText}" IsReadOnly="True" Width="170"/>
              <DataGridTextColumn Header="Ergebnis" Binding="{Binding Result}" IsReadOnly="True" Width="120"/>
            </DataGrid.Columns>
          </DataGrid>
          <DockPanel Grid.Row="2" Margin="0,8,0,0" LastChildFill="False">
            <TextBlock Name="TxtPHint" VerticalAlignment="Center" Foreground="#555" Text="Tipp: Filter auf ein KB oder Paket setzen und 'Alle anhaken' wählt es auf allen Clients aus. Zeilen markieren und 'Markierte an/aus' für gezielte Auswahl."/>
            <Button Name="BtnInstallSel" DockPanel.Dock="Right" Content="③ Auswahl installieren" Style="{StaticResource Primary}" MinHeight="34" Margin="0"/>
          </DockPanel>
        </Grid>
      </TabItem>

      <!-- ================== Tab 3: Status je System / Software ================== -->
      <TabItem Name="TabStatus" Header="  ④ Status je System / Software  ">
        <Grid Margin="6">
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
          <DockPanel Grid.Row="0" Margin="0,0,0,6" LastChildFill="False">
            <TextBlock Text="Ansicht:" VerticalAlignment="Center" Margin="0,0,4,0"/>
            <ComboBox Name="CmbStatusView" Width="150" SelectedIndex="0" Margin="0,0,12,0">
              <ComboBoxItem Content="je Software / Update"/><ComboBoxItem Content="je System"/>
            </ComboBox>
            <TextBlock Text="Filter:" VerticalAlignment="Center" Margin="0,0,4,0"/>
            <TextBox Name="TxtSFilter" Width="200" Padding="3" Margin="0,0,8,0"/>
            <CheckBox Name="ChkSOpen" Content="nur offene / fehlerhafte" VerticalAlignment="Center" Margin="0,0,12,0"/>
            <Button Name="BtnSRefresh" Content="Aktualisieren" Width="100"/>
            <TextBlock Name="TxtSCount" DockPanel.Dock="Right" VerticalAlignment="Center" FontWeight="SemiBold"/>
          </DockPanel>
          <DataGrid Name="GridStatus" Grid.Row="1" AutoGenerateColumns="False" CanUserAddRows="False" HeadersVisibility="Column" IsReadOnly="True"
                    GridLinesVisibility="Horizontal">
            <DataGrid.RowStyle>
              <Style TargetType="DataGridRow">
                <Style.Triggers>
                  <DataTrigger Binding="{Binding AllDone}" Value="True"><Setter Property="Background" Value="#E8F5E9"/></DataTrigger>
                  <DataTrigger Binding="{Binding HasFailed}" Value="True"><Setter Property="Background" Value="#FDECEA"/></DataTrigger>
                </Style.Triggers>
              </Style>
            </DataGrid.RowStyle>
            <DataGrid.Columns>
              <DataGridTextColumn Header="Software / Update" Binding="{Binding Name}" Width="300"/>
              <DataGridTextColumn Header="Typ" Binding="{Binding Type}" Width="105"/>
              <DataGridTextColumn Header="Rechner" Binding="{Binding Total}" Width="65"/>
              <DataGridTextColumn Header="ausstehend" Binding="{Binding Pending}" Width="75"/>
              <DataGridTextColumn Header="läuft" Binding="{Binding Running}" Width="50"/>
              <DataGridTextColumn Header="installiert" Binding="{Binding Installed}" Width="70"/>
              <DataGridTextColumn Header="Fehler" Binding="{Binding Failed}" Width="55"/>
              <DataGridTextColumn Header="Stand" Binding="{Binding State}" Width="150"/>
              <DataGridTextColumn Header="ausstehend / Fehler auf" Binding="{Binding Detail}" Width="*"/>
            </DataGrid.Columns>
          </DataGrid>
          <TextBlock Grid.Row="2" Margin="0,6,0,0" Foreground="#555" Text="Grundlage ist der letzte Scan plus die Ergebnisse der Installationen danach. Grün = überall installiert, rot = mindestens ein Fehler."/>
        </Grid>
      </TabItem>

      <!-- ================== Tab 5: Verlauf & Sperren ================== -->
      <TabItem Name="TabHistory" Header="  Verlauf &amp; Sperren  ">
        <Grid Margin="6">
          <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="6"/><ColumnDefinition Width="380"/></Grid.ColumnDefinitions>
          <DockPanel Grid.Column="0">
            <WrapPanel DockPanel.Dock="Top" Orientation="Horizontal" Margin="0,0,0,6">
              <Button Name="BtnHLoad" Content="Verlauf der gewählten Computer laden" Style="{StaticResource Primary}"/>
              <TextBlock Text="Filter:" VerticalAlignment="Center" Margin="10,0,4,0"/>
              <TextBox Name="TxtHFilter" Width="180" Padding="3" Margin="0,0,8,0"/>
              <CheckBox Name="ChkHFailed" Content="nur Fehler" VerticalAlignment="Center" Margin="0,0,16,0"/>
              <Button Name="BtnHUninstall" Content="Markiertes deinstallieren …" ToolTip="Deinstalliert das markierte Update (KB) auf diesem Computer (wusa, ersatzweise DISM). Kein automatischer Neustart."/>
              <Button Name="BtnHBlock" Content="Markiertes sperren …"/>
            </WrapPanel>
            <TextBlock DockPanel.Dock="Bottom" Name="TxtHCount" Margin="0,6,0,0" Foreground="#555"/>
            <DataGrid Name="GridHistory" AutoGenerateColumns="False" CanUserAddRows="False" HeadersVisibility="Column" IsReadOnly="True" SelectionMode="Extended">
              <DataGrid.RowStyle>
                <Style TargetType="DataGridRow">
                  <Style.Triggers>
                    <DataTrigger Binding="{Binding Result}" Value="Failed"><Setter Property="Background" Value="#FDECEA"/></DataTrigger>
                    <DataTrigger Binding="{Binding Operation}" Value="Deinstallation"><Setter Property="Background" Value="#FFF8E1"/></DataTrigger>
                  </Style.Triggers>
                </Style>
              </DataGrid.RowStyle>
              <DataGrid.Columns>
                <DataGridTextColumn Header="Computer" Binding="{Binding ComputerName}" Width="110"/>
                <DataGridTextColumn Header="Datum" Binding="{Binding Date}" Width="120"/>
                <DataGridTextColumn Header="Quelle" Binding="{Binding Source}" Width="105"/>
                <DataGridTextColumn Header="Update / Paket" Binding="{Binding Title}" Width="*"/>
                <DataGridTextColumn Header="KB / Id" Binding="{Binding KB}" Width="110"/>
                <DataGridTextColumn Header="Vorgang" Binding="{Binding Operation}" Width="100"/>
                <DataGridTextColumn Header="Ergebnis" Binding="{Binding Result}" Width="130"/>
                <DataGridTextColumn Header="Code" Binding="{Binding HResult}" Width="90"/>
              </DataGrid.Columns>
            </DataGrid>
          </DockPanel>
          <DockPanel Grid.Column="2">
            <TextBlock DockPanel.Dock="Top" Text="Zentral gesperrt (wird nirgends installiert)" FontWeight="SemiBold" Margin="0,4,0,6"/>
            <WrapPanel DockPanel.Dock="Bottom" Orientation="Horizontal" Margin="0,6,0,0">
              <Button Name="BtnBAdd" Content="Hinzufügen …"/>
              <Button Name="BtnBRemove" Content="Sperre aufheben"/>
            </WrapPanel>
            <DataGrid Name="GridBlocked" AutoGenerateColumns="False" CanUserAddRows="False" HeadersVisibility="Column" IsReadOnly="True">
              <DataGrid.Columns>
                <DataGridTextColumn Header="KB / Id" Binding="{Binding Id}" Width="120"/>
                <DataGridTextColumn Header="Grund" Binding="{Binding Reason}" Width="*"/>
                <DataGridTextColumn Header="seit" Binding="{Binding BlockedAt}" Width="80"/>
              </DataGrid.Columns>
            </DataGrid>
          </DockPanel>
        </Grid>
      </TabItem>

      <!-- ================== Tab: Automatik ================== -->
      <TabItem Name="TabAuto" Header="  Automatik  ">
        <Grid Margin="6">
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
          <TextBlock Grid.Row="0" TextWrapping="Wrap" Foreground="#444" Margin="0,0,0,6"
                     Text="Update-Ringe laufen automatisch nacheinander: erst Pilot, nach einigen Tagen ohne Probleme die Breite, danach die Server, jeweils im eigenen Wartungsfenster. Ringe, Tage, Uhrzeiten und Fenster stehen in der Konfiguration (Bereich Rings). Ein Ring startet nur, wenn sein Vorgänger-Ring erfolgreich war."/>
          <DataGrid Name="GridRings" Grid.Row="1" AutoGenerateColumns="False" CanUserAddRows="False" HeadersVisibility="Column" IsReadOnly="True">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Ring" Binding="{Binding Name}" Width="90"/>
              <DataGridTextColumn Header="aktiv" Binding="{Binding Enabled}" Width="50"/>
              <DataGridTextColumn Header="Ziel" Binding="{Binding Target}" Width="*"/>
              <DataGridTextColumn Header="Zeitplan" Binding="{Binding Schedule}" Width="140"/>
              <DataGridTextColumn Header="Fenster" Binding="{Binding Window}" Width="90"/>
              <DataGridTextColumn Header="Neustart" Binding="{Binding Reboot}" Width="120"/>
              <DataGridTextColumn Header="nach Ring" Binding="{Binding RequireRing}" Width="75"/>
              <DataGridTextColumn Header="Letzter Lauf" Binding="{Binding LastRun}" Width="115"/>
              <DataGridTextColumn Header="Ergebnis" Binding="{Binding LastResult}" Width="220"/>
              <DataGridTextColumn Header="Task" Binding="{Binding Task}" Width="170"/>
              <DataGridTextColumn Header="Nächster Lauf" Binding="{Binding NextRun}" Width="115"/>
            </DataGrid.Columns>
          </DataGrid>
          <WrapPanel Grid.Row="2" Orientation="Horizontal" Margin="0,8,0,0">
            <Button Name="BtnRingRefresh" Content="Aktualisieren"/>
            <Button Name="BtnRingRun" Content="Markierten Ring jetzt ausführen" Style="{StaticResource Primary}"/>
            <Button Name="BtnRingSched" Content="Zeitpläne einrichten …" ToolTip="Legt je aktivem Ring einen geplanten Task auf diesem Server an (Konto mit Adminrechten auf den Clients oder gMSA)"/>
            <Button Name="BtnRingUnsched" Content="Zeitpläne entfernen" Margin="0,0,20,4"/>
            <Button Name="BtnNotifyTest" Content="Benachrichtigung testen" ToolTip="Schickt eine Test-Zusammenfassung an Teams/Mail (Bereich Notify der Konfiguration)"/>
            <Button Name="BtnRingConfig" Content="Konfiguration bearbeiten"/>
          </WrapPanel>
        </Grid>
      </TabItem>

      <!-- ================== Tab: Compliance ================== -->
      <TabItem Name="TabCompliance" Header="  Compliance  ">
        <Grid Margin="6">
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
          <DockPanel Grid.Row="0" Margin="0,0,0,6" LastChildFill="False">
            <Button Name="BtnCRefresh" Content="Aktualisieren"/>
            <Button Name="BtnCReport" Content="Dashboard öffnen (HTML)" Style="{StaticResource Primary}"/>
            <StackPanel Orientation="Horizontal" Margin="16,0,0,0" VerticalAlignment="Center">
              <Border Background="#C8E6C9" CornerRadius="3" Padding="8,2" Margin="0,0,4,0"><TextBlock Name="TxtCGreen" Text="Grün 0"/></Border>
              <Border Background="#FFE082" CornerRadius="3" Padding="8,2" Margin="0,0,4,0"><TextBlock Name="TxtCYellow" Text="Gelb 0"/></Border>
              <Border Background="#EF9A9A" CornerRadius="3" Padding="8,2"><TextBlock Name="TxtCRed" Text="Rot 0"/></Border>
            </StackPanel>
            <TextBlock DockPanel.Dock="Right" VerticalAlignment="Center" Foreground="#555" Text="Grün = in den letzten 14 Tagen aktuell, Gelb = bis 30 Tage oder offenes P1, Rot = länger"/>
          </DockPanel>
          <DataGrid Name="GridCompliance" Grid.Row="1" AutoGenerateColumns="False" CanUserAddRows="False" HeadersVisibility="Column" IsReadOnly="True">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Computer" Binding="{Binding Computer}" Width="140"/>
              <DataGridTemplateColumn Header="Ampel" Width="70" SortMemberPath="Light">
                <DataGridTemplateColumn.CellTemplate>
                  <DataTemplate>
                    <Border Name="A" Style="{StaticResource StatusCell}"><TextBlock Text="{Binding Light}" FontWeight="SemiBold"/></Border>
                    <DataTemplate.Triggers>
                      <DataTrigger Binding="{Binding Light}" Value="Grün"><Setter TargetName="A" Property="Background" Value="#C8E6C9"/></DataTrigger>
                      <DataTrigger Binding="{Binding Light}" Value="Gelb"><Setter TargetName="A" Property="Background" Value="#FFE082"/></DataTrigger>
                      <DataTrigger Binding="{Binding Light}" Value="Rot"><Setter TargetName="A" Property="Background" Value="#EF9A9A"/></DataTrigger>
                    </DataTemplate.Triggers>
                  </DataTemplate>
                </DataGridTemplateColumn.CellTemplate>
              </DataGridTemplateColumn>
              <DataGridTextColumn Header="Tage seit aktuell" Binding="{Binding Days}" Width="110"/>
              <DataGridTextColumn Header="zuletzt aktuell" Binding="{Binding LastUpToDate}" Width="105"/>
              <DataGridTextColumn Header="zuletzt gesehen" Binding="{Binding LastSeen}" Width="125"/>
              <DataGridTextColumn Header="letzter Status" Binding="{Binding LastStatus}" Width="100"/>
              <DataGridTextColumn Header="offen" Binding="{Binding Pending}" Width="55"/>
              <DataGridTextColumn Header="davon P1" Binding="{Binding PendingP1}" Width="65"/>
              <DataGridTextColumn Header="Neustart offen" Binding="{Binding Reboot}" Width="100"/>
              <DataGridTextColumn Header="Build" Binding="{Binding OSBuild}" Width="*"/>
            </DataGrid.Columns>
          </DataGrid>
        </Grid>

      </TabItem>
      <!-- ================== Tab: Netzwerk & Domäne ================== -->
      <TabItem Name="TabDomain" Header="  Netzwerk &amp; Domäne  ">
        <Grid Margin="6">
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
          <WrapPanel Grid.Row="0" Margin="0,0,0,6">
            <Button Name="BtnDdScan" Content="Erfassen (mit Netzwerkscan)" Style="{StaticResource Primary}"/>
            <Button Name="BtnDdQuick" Content="Erfassen (nur AD/DHCP/DNS/CA)"/>
            <Button Name="BtnDdOpen" Content="Bericht öffnen (HTML)"/>
            <Button Name="BtnDdExport" Content="Exportieren …"/>
            <Button Name="BtnDdMap" Content="Netzwerkplan (grafisch) …"/>
            <TextBlock Name="TxtDdStand" VerticalAlignment="Center" Margin="12,0,0,0" Foreground="#555" Text="Noch nicht erfasst."/>
          </WrapPanel>
          <ItemsControl Name="PnlDdKpi" Grid.Row="1" Margin="0,0,0,6">
            <ItemsControl.ItemsPanel><ItemsPanelTemplate><WrapPanel/></ItemsPanelTemplate></ItemsControl.ItemsPanel>
          </ItemsControl>
          <DockPanel Grid.Row="2" Margin="0,0,0,6">
            <TextBlock Text="Ansicht:" VerticalAlignment="Center" Margin="0,0,6,0"/>
            <ComboBox Name="CmbDdView" Width="230" Margin="0,0,12,0"/>
            <TextBlock Name="TxtDdCount" DockPanel.Dock="Right" VerticalAlignment="Center" Margin="10,0,0,0"/>
            <TextBlock Text="Filter:" VerticalAlignment="Center" Margin="0,0,6,0"/>
            <TextBox Name="TxtDdFilter" Padding="3"/>
          </DockPanel>
          <DataGrid Name="GridDd" Grid.Row="3" AutoGenerateColumns="False" IsReadOnly="True" CanUserAddRows="False" HeadersVisibility="Column" AlternatingRowBackground="#F8FAFC"/>
        </Grid>
      </TabItem>
    </TabControl>

    <GridSplitter Grid.Row="3" Height="5" HorizontalAlignment="Stretch" Background="Transparent" ResizeDirection="Rows"/>
    <TextBox Name="TxtLog" Grid.Row="4" Margin="8,0,8,0" IsReadOnly="True" TextWrapping="Wrap" FontFamily="Consolas" FontSize="12" VerticalScrollBarVisibility="Auto"
             HorizontalScrollBarVisibility="Auto" Background="#1E1E1E" Foreground="#DDDDDD" Padding="4"/>

    <Border Grid.Row="5" Background="White" BorderBrush="#D0D7E2" BorderThickness="0,1,0,0" Padding="8,5" Margin="0,6,0,0">
      <DockPanel>
        <TextBlock Name="TxtProgress" DockPanel.Dock="Right" VerticalAlignment="Center" Margin="6,0,0,0" Width="60"/>
        <ProgressBar Name="Progress" DockPanel.Dock="Right" Width="180" Height="14"/>
        <ToggleButton Name="TglAutoPing" DockPanel.Dock="Right" Margin="0,0,14,0" Cursor="Hand" Focusable="False"
                      ToolTip="Erreichbarkeit alle 5 Minuten automatisch prüfen (I = an, O = aus) - wie Computer › Erreichbarkeit alle 5 Minuten prüfen">
          <ToggleButton.Template>
            <ControlTemplate TargetType="ToggleButton">
              <StackPanel Orientation="Horizontal" Background="Transparent">
                <TextBlock Text="Auto-Erreichbarkeit" VerticalAlignment="Center" Margin="0,0,6,0" Foreground="#444"/>
                <Border Name="Track" Width="44" Height="20" CornerRadius="10" Background="#BDBDBD">
                  <Grid>
                    <TextBlock Name="Lbl" Text="O" Foreground="White" FontWeight="Bold" FontSize="11" VerticalAlignment="Center" HorizontalAlignment="Right" Margin="0,0,8,0"/>
                    <Ellipse Name="Knob" Width="16" Height="16" Fill="White" HorizontalAlignment="Left" Margin="2,0,0,0"/>
                  </Grid>
                </Border>
              </StackPanel>
              <ControlTemplate.Triggers>
                <Trigger Property="IsChecked" Value="True">
                  <Setter TargetName="Track" Property="Background" Value="#43A047"/>
                  <Setter TargetName="Knob" Property="HorizontalAlignment" Value="Right"/>
                  <Setter TargetName="Knob" Property="Margin" Value="0,0,2,0"/>
                  <Setter TargetName="Lbl" Property="Text" Value="I"/>
                  <Setter TargetName="Lbl" Property="HorizontalAlignment" Value="Left"/>
                  <Setter TargetName="Lbl" Property="Margin" Value="9,0,0,0"/>
                </Trigger>
              </ControlTemplate.Triggers>
            </ControlTemplate>
          </ToggleButton.Template>
        </ToggleButton>
        <StackPanel Orientation="Horizontal" DockPanel.Dock="Left" Margin="0,0,12,0">
          <Border Background="#ECEFF1" CornerRadius="3" Padding="6,1" Margin="0,0,4,0"><TextBlock Name="CntTotal" Text="Gesamt 0"/></Border>
          <Border Background="#BBDEFB" CornerRadius="3" Padding="6,1" Margin="0,0,4,0"><TextBlock Name="CntRun" Text="Läuft 0"/></Border>
          <Border Background="#C8E6C9" CornerRadius="3" Padding="6,1" Margin="0,0,4,0"><TextBlock Name="CntOk" Text="Erfolgreich 0"/></Border>
          <Border Background="#FFE082" CornerRadius="3" Padding="6,1" Margin="0,0,4,0"><TextBlock Name="CntPartial" Text="Teilweise 0"/></Border>
          <Border Background="#EF9A9A" CornerRadius="3" Padding="6,1" Margin="0,0,4,0"><TextBlock Name="CntFail" Text="Fehler 0"/></Border>
          <Border Background="#E0E0E0" CornerRadius="3" Padding="6,1" Margin="0,0,4,0"><TextBlock Name="CntOff" Text="Offline 0"/></Border>
          <Border Background="#FFCCBC" CornerRadius="3" Padding="6,1"><TextBlock Name="CntReboot" Text="Neustart 0"/></Border>
        </StackPanel>
        <TextBlock Name="RunSpinner" Visibility="Collapsed" VerticalAlignment="Center" Margin="0,0,6,0" FontFamily="Segoe MDL2 Assets" FontSize="14"
                   Foreground="#2B579A" Text="&#xE72C;" RenderTransformOrigin="0.5,0.5" ToolTip="Ein Auftrag läuft im Hintergrund - die Oberfläche bleibt bedienbar.">
          <TextBlock.RenderTransform><RotateTransform Angle="0"/></TextBlock.RenderTransform>
        </TextBlock>
        <TextBlock Name="TxtStatus" VerticalAlignment="Center" Text="Bereit."/>
      </DockPanel>
    </Border>
  </Grid>
</Window>
'@

$window = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $xaml))
$ui = @{}
$xaml.SelectNodes('//*[@Name]') | ForEach-Object { $n = $_.GetAttribute('Name'); $o = $window.FindName($n); if ($o) { $ui[$n] = $o } }

$clients = New-Object 'System.Collections.ObjectModel.ObservableCollection[DUGui34.ClientItem]'
$pending = New-Object 'System.Collections.ObjectModel.ObservableCollection[DUGui34.UpdateItem]'
$ui.GridClients.ItemsSource = $clients
$ui.GridPending.ItemsSource = $pending
$pendingView = [System.Windows.Data.CollectionViewSource]::GetDefaultView($pending)
$ui.TxtConfig.Text = $ConfigPath
$guiVersion = (Get-Module DomainUpdate).Version.ToString()
if ($script:IsLokal) { $guiVersion = [string](Get-DUEdition).Version }
$window.Title = "WinDomain Toolkit v$guiVersion"
$state = @{ PS = $null; Handle = $null; LogIndex = 0; ReportDir = $null; RunTotal = 0; OnDone = $null; FillPending = $false }

# =============================================================================
# Hilfsfunktionen
# =============================================================================
function Get-ErrText($Err) {
    # Fehlermeldung + Fundstelle (Datei/Zeile), damit Fehlermeldungen im Protokoll eindeutig zuzuordnen sind
    $m = [string]$Err.Exception.Message
    try { $ii = $Err.InvocationInfo; if ($ii -and $ii.ScriptName) { $m += " [$(Split-Path $ii.ScriptName -Leaf):$($ii.ScriptLineNumber)]" } } catch { }
    # Aufrufkette (innerste Stelle zuerst), damit auch Fehler innerhalb des Moduls genau zu finden sind
    try { $st = @(([string]$Err.ScriptStackTrace) -split "`r?`n" | Where-Object { $_ } | Select-Object -First 4)
          if (-not $st -and $Err.Exception.InnerException) { $st = @([string]$Err.Exception.InnerException.Message) }
          if ($st) { $m += [Environment]::NewLine + '    Stelle: ' + ($st -join ' <- ') } } catch { }
    try { $in = $Err.Exception; $d = 0; while ($in.InnerException -and $d -lt 3) { $in = $in.InnerException; $d++ }; if ($d -gt 0) { $m += [Environment]::NewLine + "    Ursache: $($in.GetType().Name): $($in.Message)" } } catch { }
    $m
}
function Add-Log([string]$Text) {
    # Protokollfenster begrenzen (sehr lange Texte machen jedes Anhängen langsam): älteste 1000 Zeilen entfernen
    if ($ui.TxtLog.LineCount -gt 5000) { try { $cut = $ui.TxtLog.GetCharacterIndexFromLineIndex(1000); if ($cut -gt 0) { $ui.TxtLog.Select(0, $cut); $ui.TxtLog.SelectedText = '' } } catch { } }
    $ui.TxtLog.AppendText($Text + [Environment]::NewLine)
    $ui.TxtLog.ScrollToEnd()
}
function Set-Busy([bool]$Busy, [string]$Text) {
    foreach ($b in 'BtnLoad', 'BtnPing', 'BtnScan', 'BtnInstall', 'BtnManual', 'BtnLocal', 'BtnInstallSel',
                   'BtnWDeploy', 'BtnWStatus', 'BtnWRemove', 'BtnWPublish', 'BtnWImport', 'BtnRGpo', 'BtnRRemote', 'BtnRLocal',
                   'BtnRbSet', 'BtnRbGet', 'BtnRbClear', 'BtnActivity', 'MnuHistory', 'MnuResetCache', 'MnuUninstallKB',
                   'MnuKev', 'BtnHLoad', 'BtnHUninstall', 'MnuWol', 'BtnRingRun', 'BtnRingSched', 'BtnRingUnsched', 'BtnNotifyTest',
                   'MnuGmsa', 'MnuSign', 'MnuHttps', 'MnuCacheInit',
                   'MnuRestartNow', 'MnuShutdownNow', 'MnuSysCollect', 'MnuSwInstall', 'MnuSwUninstall', 'MnuWorkerGpo') { $ui[$b].IsEnabled = -not $Busy }
    $ui.BtnCancel.IsEnabled = $Busy
    $ui.Progress.IsIndeterminate = $Busy
    # drehendes Symbol in der Statusleiste: zeigt, dass ein Auftrag läuft (und die Oberfläche lebt)
    try {
        $rt = $ui.RunSpinner.RenderTransform
        if ($Busy) {
            $ui.RunSpinner.Visibility = 'Visible'
            $an = New-Object System.Windows.Media.Animation.DoubleAnimation(0, 360, (New-Object System.Windows.Duration([TimeSpan]::FromSeconds(1.2))))
            $an.RepeatBehavior = [System.Windows.Media.Animation.RepeatBehavior]::Forever
            $rt.BeginAnimation([System.Windows.Media.RotateTransform]::AngleProperty, $an)
        }
        else { $rt.BeginAnimation([System.Windows.Media.RotateTransform]::AngleProperty, $null); $ui.RunSpinner.Visibility = 'Collapsed' }
    } catch { }
    if (-not $Busy) { $ui.Progress.Maximum = 1; $ui.Progress.Value = 1 }
    if ($Text) { $ui.TxtStatus.Text = $Text }
}
function Invoke-UiRefresh { $window.Dispatcher.Invoke([action] {}, 'Render') }
function Get-Config { Import-DUConfig -Path $ui.TxtConfig.Text }
function Get-SelectedClients { @($clients | Where-Object Selected) }
function Find-Client([string]$Target) {
    $short = ($Target -split '\.')[0]
    $clients | Where-Object { $_.Target -eq $Target -or $_.Name -eq $short } | Select-Object -First 1
}

$statusMap = @{ Success = 'Erfolgreich'; Partial = 'Teilweise'; Failed = 'Fehler'; FEHLER = 'Fehler'
                Unreachable = 'Offline'; 'nicht erreichbar' = 'Offline'; Stale = 'Veraltet'; Busy = 'Beschäftigt' }
function ConvertTo-GuiStatus([string]$s) { if ($statusMap.ContainsKey($s)) { $statusMap[$s] } else { $s } }

function Update-Counters {
    $all = @($clients)
    $cnt = { param($v) @($all | Where-Object { $_.Status -eq $v }).Count }
    $ui.CntTotal.Text   = "Gesamt $($all.Count)"
    $ui.CntRun.Text     = "Läuft $(& $cnt 'Läuft …')"
    $ui.CntOk.Text      = "Erfolgreich $(& $cnt 'Erfolgreich')"
    $ui.CntPartial.Text = "Teilweise $(& $cnt 'Teilweise')"
    $ui.CntFail.Text    = "Fehler $(& $cnt 'Fehler')"
    $ui.CntOff.Text     = "Offline $(& $cnt 'Offline')"
    $ui.CntReboot.Text  = "Neustart $(@($all | Where-Object { $_.Info -like '*Neustart: ja*' }).Count)"
    if ($state.RunTotal -gt 0) {
        $done = $state.RunTotal - (& $cnt 'Läuft …')
        $ui.TxtProgress.Text = "$done / $($state.RunTotal)"
    }
}
$clients.Add_CollectionChanged({ Update-Counters })

function Update-PendingCount {
    $visible = @($pendingView | ForEach-Object { $_ })
    $sel = @($pending | Where-Object Selected)
    $pcs = @($sel | ForEach-Object Target | Sort-Object -Unique).Count
    $ui.TxtPCount.Text = "Angezeigt: $($visible.Count) von $($pending.Count)   |   Ausgewählt: $($sel.Count) auf $pcs Computern"
}
function Set-PendingFilter {
    $txt  = $ui.TxtFilter.Text
    $type = $ui.CmbType.Text
    $prioMax = @(9, 1, 2, 3)[[math]::Max(0, $ui.CmbPrio.SelectedIndex)]
    $pendingView.Filter = [Predicate[object]] {
        param($i)
        if ($type -and $type -ne 'Alle Typen' -and $i.Type -ne $type) { return $false }
        if ($prioMax -lt 9) { $pn = if ($i.Priority -match '^P(\d)') { [int]$Matches[1] } else { 9 }; if ($pn -gt $prioMax) { return $false } }
        if (-not $txt) { return $true }
        ("$($i.Computer) $($i.Name) $($i.Id) $($i.CVEs) $($i.Severity)") -like "*$txt*"
    }.GetNewClosure()
    Update-PendingCount
}


# =============================================================================
# Status je System / je Software (Tab 3)
# =============================================================================
$statusRows = New-Object 'System.Collections.ObjectModel.ObservableCollection[DUGui34.StatusRow]'
$ui.GridStatus.ItemsSource = $statusRows
function Get-ItemState([string]$r) {
    if (-not $r -or $r -eq 'wartet …' -or $r -like 'ausgelassen*') { return 'Pending' }
    if ($r -match 'läuft|lädt|installiert …') { return 'Running' }
    if ($r -match '^(Succeeded|SucceededWithErrors|Success|OK)') { return 'Installed' }
    'Failed'
}
function New-StatusRow($name, $type, $id, $items) {
    $row = New-Object DUGui34.StatusRow
    $row.Name = $name; $row.Type = $type; $row.Id = $id
    $st = @($items | ForEach-Object { [pscustomobject]@{ I = $_; S = (Get-ItemState $_.Result) } })
    $row.Total = $st.Count
    $row.Pending   = @($st | Where-Object S -eq 'Pending').Count
    $row.Running   = @($st | Where-Object S -eq 'Running').Count
    $row.Installed = @($st | Where-Object S -eq 'Installed').Count
    $row.Failed    = @($st | Where-Object S -eq 'Failed').Count
    $row.State = if ($row.Total -eq 0) { '' } elseif ($row.Failed) { 'Fehler' } elseif ($row.Running) { 'läuft …' }
                 elseif ($row.Installed -eq $row.Total) { 'aktuell' } elseif ($row.Installed) { 'teilweise' } else { 'ausstehend' }
    $row
}
function Update-StatusView {
    $bySystem = $ui.CmbStatusView.SelectedIndex -eq 1
    $filter = $ui.TxtSFilter.Text
    $onlyOpen = [bool]$ui.ChkSOpen.IsChecked
    $statusRows.Clear()
    $cols = $ui.GridStatus.Columns
    if ($bySystem) {
        $cols[0].Header = 'Computer'; $cols[1].Header = 'Rolle'; $cols[2].Header = 'Updates'; $cols[8].Header = 'ausstehend / Fehler (Software)'
        $names = @($clients | ForEach-Object Name) + @($pending | ForEach-Object Computer) | Where-Object { $_ } | Sort-Object -Unique
        foreach ($n in $names) {
            $items = @($pending | Where-Object Computer -eq $n)
            $c = $clients | Where-Object Name -eq $n | Select-Object -First 1
            $row = New-StatusRow $n $(if ($c) { $c.Role } else { '' }) '' $items
            $open = @($items | Where-Object { (Get-ItemState $_.Result) -in 'Pending', 'Failed' } | ForEach-Object {
                if ((Get-ItemState $_.Result) -eq 'Failed') { "FEHLER $($_.Name)" } else { $_.Name } })
            $extra = @()
            if ($c -and $c.Status) { $extra += "Status: $($c.Status)" }
            if ($c -and $c.Reboot) { $extra += "Neustart: $($c.Reboot)" }
            if (-not $items -and -not $extra) { $row.State = 'nicht gescannt' }
            elseif (-not $items) { $row.State = 'nichts ausstehend' }
            $row.Detail = (@($open) + $extra) -join '; '
            if ($onlyOpen -and -not ($row.Pending + $row.Failed + $row.Running)) { continue }
            if ($filter -and "$($row.Name) $($row.Detail)" -notlike "*$filter*") { continue }
            $statusRows.Add($row)
        }
    }
    else {
        $cols[0].Header = 'Software / Update'; $cols[1].Header = 'Typ'; $cols[2].Header = 'Rechner'; $cols[8].Header = 'ausstehend / Fehler auf'
        foreach ($g in @($pending | Group-Object { "$($_.Type)|$($_.Key)" } | Sort-Object { $_.Group[0].Type }, { $_.Group[0].Name })) {
            $f = $g.Group[0]
            $row = New-StatusRow $f.Name $f.Type $f.Id $g.Group
            $pend = @($g.Group | Where-Object { (Get-ItemState $_.Result) -eq 'Pending' } | ForEach-Object Computer)
            $fail = @($g.Group | Where-Object { (Get-ItemState $_.Result) -eq 'Failed' } | ForEach-Object { "$($_.Computer) ($($_.Result))" })
            $parts = @(); if ($pend) { $parts += "ausstehend: $($pend -join ', ')" }; if ($fail) { $parts += "FEHLER: $($fail -join ', ')" }
            $row.Detail = $parts -join ' | '
            if ($onlyOpen -and -not ($row.Pending + $row.Failed + $row.Running)) { continue }
            if ($filter -and "$($row.Name) $($row.Id) $($row.Detail)" -notlike "*$filter*") { continue }
            $statusRows.Add($row)
        }
    }
    $ui.TxtSCount.Text = "$($statusRows.Count) Zeilen"
}

# =============================================================================
# Hintergrundlauf (Oberfläche bleibt bedienbar)
# =============================================================================
$timer = New-Object System.Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromSeconds(1)   # läuft dauerhaft, liest Meldungen + zeigt Laufzeit
# v5.1.2: Läufe (Scan, Installation, Worker verteilen …) laufen in einem EIGENEN powershell.exe-Prozess.
# Die Oberfläche liest nur dessen Protokolldatei - nichts, was der Lauf tut, kann sie blockieren.
$script:RunnerScript = @'
param([string]$Dir, [string]$ModulePath, [string]$Cmd)
$ErrorActionPreference = 'Continue'
$enc = New-Object Text.UTF8Encoding($false)
$log = Join-Path $Dir 'log.txt'
function Out-RunLog([string]$t) { foreach ($l in ($t -split "`r?`n")) { [IO.File]::AppendAllText($log, $l + "`n", $enc) } }
Out-RunLog ('{0:yyyy-MM-dd HH:mm:ss} [GUI  ] Hintergrundprozess {1} gestartet, lade Modul …' -f (Get-Date), $PID)
try {
    $P = Import-Clixml (Join-Path $Dir 'params.xml')
    $ps = [powershell]::Create()
    [void]$ps.AddScript({
        param($M, $C, $Prm)
        Import-Module $M -Force
        Write-Host ('{0:yyyy-MM-dd HH:mm:ss} [GUI  ] Modul geladen, starte {1} …' -f (Get-Date), $C)
        & $C @Prm
    }).AddArgument($ModulePath).AddArgument($Cmd).AddArgument($P)
    $h = $ps.BeginInvoke()
    $i = 0; $e = 0; $w = 0
    $pump = {
        $info = $ps.Streams.Information
        while ($script:i -lt $info.Count) { Out-RunLog ([string]$info[$script:i].MessageData); $script:i++ }
        $err = $ps.Streams.Error
        while ($script:e -lt $err.Count) { Out-RunLog "FEHLER: $($err[$script:e].Exception.Message)"; $script:e++ }
        $wrn = $ps.Streams.Warning
        while ($script:w -lt $wrn.Count) { Out-RunLog "WARNUNG: $($wrn[$script:w].Message)"; $script:w++ }
    }
    while (-not $h.IsCompleted) { Start-Sleep -Milliseconds 300; . $pump }
    $res = @()
    try { $res = @($ps.EndInvoke($h)) } catch { $x = $_.Exception; while ($x.InnerException) { $x = $x.InnerException }; Out-RunLog "FEHLER: $($x.Message)" }
    . $pump
    $res | Export-Clixml -Path (Join-Path $Dir 'result.tmp') -Depth 8   # einzeln, damit Import-Clixml die Liste liefert
    Move-Item (Join-Path $Dir 'result.tmp') (Join-Path $Dir 'result.xml') -Force
}
catch { Out-RunLog "FEHLER: Hintergrundprozess: $($_.Exception.Message)" }
'@

# Zwischenstände einer Zeile im Tab 'Ausstehende Updates' (werden laufend ersetzt, Ergebnisse nicht)
$script:RunningResultPattern = '^(wartet|läuft|sucht Updates|Inventar|lädt herunter|installiert \d+ %|installiert …|hängt\?|dauert|fertig, Ergebnis folgt)'

function Invoke-RunMessage([string]$msg) {
    Add-Log $msg
    if ($msg -match 'Reports: (.+)$') { $state.ReportDir = $Matches[1].Trim() }
    if ($msg -match '\] (\S+) : Wartung \| (.+)$') {
        $c = Find-Client $Matches[1]
        if ($c) { $c.Activity = $Matches[2].Trim() }
    }
    elseif ($msg -match '\] (\S+) : Hinweis \| (.+)$') {
        $hint = $Matches[2].Trim(); $c = Find-Client $Matches[1]
        if ($c) { $c.Info = "Achtung: $hint" }
        $short = ($Matches[1] -split '\.')[0]
        # Windows arbeitet nachweislich (TiWorker/Download) -> "dauert", sonst "hängt?"
        $word = if ($hint -match 'Windows installiert noch|Download läuft|anderer Installer läuft') { 'dauert' } else { 'hängt?' }
        foreach ($p in @($pending | Where-Object { $_.Computer -eq $short -and $_.Result -match $script:RunningResultPattern })) { $p.Result = "$word $($hint -replace '^seit (\d+) min keine Änderung – ', '($1 min) ')" }
    }
    elseif ($msg -match '\] (\S+) : Aktivität \| (.+)$') {
        $c = Find-Client $Matches[1]
        if ($c) { $c.Activity = $Matches[2].Trim() }
    }
    elseif ($msg -match '\] (\S+) : (Success|Partial|Failed|nicht erreichbar|FEHLER|Busy)') {
        $c = Find-Client $Matches[1]
        if ($c) { $c.Status = ConvertTo-GuiStatus $Matches[2] }
    }
    elseif ($msg -match '\] (\S+) : Neustartplan \| (.+)$') {
        $c = Find-Client $Matches[1]
        if ($c) { $c.Reboot = $Matches[2].Trim() }
    }
    elseif ($msg -match '\] (\S+) : Neustart (.+)$') {
        $c = Find-Client $Matches[1]
        if ($c) { $c.Reboot = $Matches[2].Trim() }
    }
    elseif ($msg -match '\] (\S+) : Ergebnis \| (\S+) \| (.+?) \| (.*)$') {
        $short = ($Matches[1] -split '\.')[0]; $key = $Matches[3].Trim(); $res = $Matches[4].Trim()
        $p = $pending | Where-Object { $_.Computer -eq $short -and ($_.Key -eq $key -or $_.Name -eq $key -or $_.Id -eq $key) } | Select-Object -First 1
        if ($p) { $p.Result = $res }
    }
    elseif ($msg -match '\] (\S+) : (läuft seit .+|Worker fertig.*)$') {
        $text = $Matches[2]
        $c = Find-Client $Matches[1]
        if ($c) { $c.Info = $text }
        $short = ($Matches[1] -split '\.')[0]
        # Zwischenstände (wartet/läuft/sucht/lädt/installiert/hängt?) laufend ersetzen; nur echte Ergebnisse bleiben stehen.
        # Vorher blieb eine Zeile nach "sucht Updates …" für den ganzen Lauf auf diesem Text stehen.
        foreach ($p in @($pending | Where-Object { $_.Computer -eq $short -and $_.Result -match $script:RunningResultPattern })) {
            $min = if ($text -match '^läuft seit (\d+) min') { " ($($Matches[1]) min)" } else { '' }
            if ($text -match 'Worker fertig') { $p.Result = 'fertig, Ergebnis folgt …' }
            elseif (($p.Name -and $text.Contains($p.Name)) -or ($p.Id -and $text.Contains($p.Id)) -or ($p.Key -and $text.Contains($p.Key))) {
                if ($text -match 'Download (\d+) % \((\d+)/(\d+) MB\)') { $p.Result = "lädt herunter $($Matches[1]) % ($($Matches[2])/$($Matches[3]) MB)$min" }
                elseif ($text -match 'Download (\d+) MB geladen') { $p.Result = "lädt herunter ($($Matches[1]) MB)$min" }
                elseif ($text -match 'Download (\d+) %') { $p.Result = "lädt herunter $($Matches[1]) %$min" }
                elseif ($text -match 'Download') { $p.Result = "lädt herunter …$min" }
                elseif ($text -match 'Installation (\d+) %') { $p.Result = "installiert $($Matches[1]) %$min" }
                elseif ($text -match 'wartet auf andere Installation') { $p.Result = "wartet auf andere Installation …$min" }
                elseif ($text -match 'Installation|winget') { $p.Result = "installiert …$min" }
            }
            elseif ($text -match 'Suche') { $p.Result = 'sucht Updates …' }
            elseif ($text -match 'Inventar') { $p.Result = 'Inventar …' }
            elseif ($text -match '\[\d+%\] (WU \d+/\d+|winget|Chocolatey)') { $p.Result = "wartet (anderes Paket läuft) …$min" }
            else { $p.Result = 'läuft …' }
        }
    }
}

function Read-RunStreams {
    # neue Zeilen aus der Protokolldatei des Laufs (höchstens 400 je Aufruf, damit die Oberfläche flüssig bleibt)
    param($run, [switch]$All)
    $f = Join-Path $run.Dir 'log.txt'
    if (-not (Test-Path -LiteralPath $f)) { return }
    $fs = $null
    try {
        $fs = New-Object IO.FileStream($f, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
        if ($fs.Length -gt $run.Pos) {
            [void]$fs.Seek($run.Pos, 'Begin')
            $buf = New-Object byte[] ([int][math]::Min($fs.Length - $run.Pos, 4MB))
            $n = $fs.Read($buf, 0, $buf.Length)
            $last = [Array]::LastIndexOf($buf, [byte]10, $n - 1)
            if ($last -ge 0) {
                $text = [Text.Encoding]::UTF8.GetString($buf, 0, $last + 1)
                $run.Pos += $last + 1
                foreach ($l in ($text -split "`n")) { if ($l -ne '') { $run.Lines.Enqueue($l.TrimEnd("`r")) } }
            }
        }
    }
    finally { if ($fs) { $fs.Dispose() } }
    $max = if ($All) { [int]::MaxValue } else { 400 }
    $k = 0
    while ($run.Lines.Count -and $k -lt $max) {
        $state.LastMsgTime = Get-Date
        try { Invoke-RunMessage $run.Lines.Dequeue() } catch { }
        $k++
    }
    if ($k) {
        Update-Counters
        if ($ui.Tabs.SelectedItem -eq $ui.TabStatus) { Update-StatusView }
    }
}

# Ergebnis-Handler (öffnen oft Fenster) NACH dem Zeitgeber-Ereignis ausführen: ein Fenster im
# Zeitgeber-Ereignis hält den Zeitgeber an, und Laufanzeige/Protokoll bleiben stehen.
$script:doneQueue = New-Object System.Collections.Queue
function Invoke-DeferredDone {
    while ($script:doneQueue.Count) {
        $d = $script:doneQueue.Dequeue()
        try { $script:lastDetachedError = $d.Error; & $d.Fn $d.Out } catch { Add-Log "FEHLER: $(Get-ErrText $_)" }
    }
}
function Add-DeferredDone([scriptblock]$Fn, $Out, $Err) {
    if (-not $Fn) { return }
    $script:doneQueue.Enqueue(@{ Fn = $Fn; Out = $Out; Error = $Err })
    [void]$window.Dispatcher.BeginInvoke([action] { Invoke-DeferredDone }, [System.Windows.Threading.DispatcherPriority]::Background)
}

function Stop-RunProcess($run) {
    try { if ($run.Proc -and -not $run.Proc.HasExited) { & taskkill.exe /PID $run.Proc.Id /T /F 2>&1 | Out-Null } } catch { }
}
function Remove-RunDir($run) { try { Remove-Item -LiteralPath $run.Dir -Recurse -Force -ErrorAction SilentlyContinue } catch { } }

$timer.Add_Tick({ try {
    $run = $state.PS
    if (-not $run) { return }
    # zuerst Laufzeit anzeigen - so ist immer sichtbar, dass die Oberfläche lebt
    if ($state.StartTime) {
        $el = (Get-Date) - $state.StartTime
        $quiet = if ($state.LastMsgTime) { [int]((Get-Date) - $state.LastMsgTime).TotalSeconds } else { 0 }
        $q = if ($quiet -ge 90) { '  -  letzte Meldung vor {0}:{1:00} min (Lauf aktiv, Ziele werden alle 10 s abgefragt)' -f [math]::Floor($quiet / 60), ($quiet % 60) } elseif ($quiet -ge 15) { "  -  letzte Meldung vor $quiet s" } else { '' }
        $stop = if ($state.StopRequested) { '  -  Abbruch läuft …' } else { '' }
        $ui.TxtStatus.Text = '{0}  -  läuft {1:00}:{2:00}{3}{4}' -f $state.Label, [math]::Floor($el.TotalMinutes), $el.Seconds, $q, $stop
    }
    try { Read-RunStreams $run } catch { $m = "Meldungen: $($_.Exception.Message)"; if ($state.LastGuiErr -ne $m) { $state.LastGuiErr = $m; Add-Log "GUI-FEHLER: $m" } }
    if (-not $run.Proc.HasExited) { return }
    # Lauf beendet (fertig oder abgebrochen)
    try { Read-RunStreams $run -All } catch { }
    $output = @()
    $rf = Join-Path $run.Dir 'result.xml'
    if (Test-Path -LiteralPath $rf) { try { $output = @(Import-Clixml -LiteralPath $rf) } catch { Add-Log "FEHLER: Ergebnis nicht lesbar: $($_.Exception.Message)" } }
    $state.PS = $null
    $aborted = [bool]$state.StopRequested
    if ($aborted -or -not (Test-Path -LiteralPath $rf)) {
        if (-not $aborted) { Add-Log "FEHLER: Hintergrundprozess unerwartet beendet (Code $(try { $run.Proc.ExitCode } catch { '?' }))." }
        foreach ($p in @($pending | Where-Object { $_.Result -match 'wartet|läuft|lädt|installiert|hängt|sucht|Inventar' })) { $p.Result = 'abgebrochen' }
        foreach ($c in @($clients | Where-Object { $_.Status -eq 'Läuft …' })) { $c.Status = ''; $c.Info = 'abgebrochen' }
    }
    Remove-RunDir $run
    $hasReport = $state.ReportDir -and (Test-Path (Join-Path $state.ReportDir 'Report.html'))
    $ui.BtnReport.IsEnabled = [bool]$hasReport
    $ui.BtnFolder.IsEnabled = [bool]$state.ReportDir
    $state.RunTotal = 0
    $el = if ($state.StartTime) { (Get-Date) - $state.StartTime } else { [timespan]::Zero }
    $state.StartTime = $null; $state.StopRequested = $null
    Set-Busy $false ('{0} ({1:00}:{2:00} min).' -f $(if ($aborted) { 'Abgebrochen' } else { 'Fertig' }), [math]::Floor($el.TotalMinutes), $el.Seconds)
    Update-Counters
    if (-not $aborted -and $state.OnDone) { Add-DeferredDone $state.OnDone $output $null }
} catch { $m = $_.Exception.Message; if ($state.LastGuiErr -ne $m) { $state.LastGuiErr = $m; Add-Log "GUI-FEHLER: $m" } } })

function Start-Background {
    param([string]$Command, [hashtable]$Params, [string]$Label, [scriptblock]$OnDone, [int]$Total = 0)
    if ($state.PS) { [System.Windows.MessageBox]::Show('Es läuft bereits ein Auftrag - bitte warten oder abbrechen.', 'WinDomain Toolkit') | Out-Null; return }
    # eigener Prozess: Parameter als Datei, Meldungen über log.txt, Ergebnis als result.xml
    $dir = Join-Path ([IO.Path]::GetTempPath()) ("WinDomainToolkit\run-{0:yyyyMMdd-HHmmss}-{1}" -f (Get-Date), ([guid]::NewGuid().ToString('N').Substring(0, 6)))
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    Export-Clixml -InputObject $Params -Path (Join-Path $dir 'params.xml') -Depth 8
    $runner = Join-Path $dir 'Runner.ps1'
    [IO.File]::WriteAllText($runner, $script:RunnerScript, (New-Object Text.UTF8Encoding($true)))
    [IO.File]::WriteAllText((Join-Path $dir 'log.txt'), '', (New-Object Text.UTF8Encoding($false)))
    $exe = Join-Path $PSHOME 'powershell.exe'; if (-not (Test-Path $exe)) { $exe = 'powershell.exe' }
    $argl = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Dir "{1}" -ModulePath "{2}" -Cmd {3}' -f $runner, $dir, $modulePath, $Command
    Add-Log ('-' * 100)
    Add-Log "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') [GUI  ] Start: $Label"
    $proc = Start-Process -FilePath $exe -ArgumentList $argl -WindowStyle Hidden -PassThru
    $state.LogIndex = 0; $state.ReportDir = $null; $state.OnDone = $OnDone; $state.RunTotal = $Total
    $state.Label = $Label; $state.StartTime = Get-Date; $state.LastMsgTime = Get-Date; $state.LastGuiErr = $null
    $state.StopRequested = $null; $state.Command = $Command
    $state.RunTargets = if ($Params.ComputerName) { @($Params.ComputerName) } elseif ($Params.Selection) { @($Params.Selection.Keys) } else { @() }
    $ui.BtnReport.IsEnabled = $false; $ui.BtnFolder.IsEnabled = $false
    $state.PS = [pscustomobject]@{ Proc = $proc; Dir = $dir; Pos = [long]0; Lines = (New-Object System.Collections.Queue) }
    Set-Busy $true $Label
    Update-Counters
}

# Ergebnis eines Update-Laufs in beide Ansichten übernehmen
$onUpdateDone = {
    param($summary)
    $fillPending = $state.FillPending
    if ($fillPending) { $pending.Clear() }
    foreach ($s in $summary) {
        $c = Find-Client $s.ComputerName
        if ($c) {
            $c.Status = ConvertTo-GuiStatus $s.Status
            $c.Info = if ($s.Status -in 'Unreachable', 'Failed', 'Busy') { [string]$s.Error } else {
                'WU {0}/{1}, winget {2}/{3} (+{4} neu), Neustart: {5} {6}' -f $s.WU_Installed, $s.WU_Found,
                    $s.Winget_Upgraded, $s.Winget_Found, $s.Winget_Installed, $(if ($s.RebootRequired) { 'ja' } else { 'nein' }), $s.RebootAction
            }
        }
        if ($s.Status -in 'Busy', 'Unreachable') {
            $short = ($s.ComputerName -split '\.')[0]
            foreach ($p in @($pending | Where-Object { $_.Computer -eq $short -and $_.Result -match $script:RunningResultPattern })) {
                $p.Result = if ($s.Status -eq 'Busy') { "ausgelassen: $(([string]$s.Error) -replace '^Installation lief noch: ', 'lief noch ')" } else { "ausgelassen (offline$(if ($s.Error) { ": $($s.Error)" }))" }
            }
        }
        foreach ($it in @($s.Items)) {
            if (-not $it) { continue }
            if ($fillPending -and $it.Action -in 'Available', 'Missing') {
                $u = New-Object DUGui34.UpdateItem
                $u.Computer = ($s.ComputerName -split '\.')[0]; $u.Target = $s.ComputerName
                $u.Type = $it.Type; $u.Name = $it.Name; $u.Id = $it.Id
                $u.Version = $it.Version; $u.Available = $it.Available
                $u.Severity = $it.Severity; $u.CVEs = $it.CVEs; $u.Categories = $it.Categories
                $u.Key = if ($it.Type -eq 'WindowsUpdate') { $it.Name } else { $it.Id }
                if ($it.Action -eq 'Missing') { $u.Version = '(fehlt)' }
                $u.Priority = [string]$it.Priority; $u.VulnNote = [string]$it.VulnNote
                $u.EPSS = if ($it.EPSS) { '{0:P1}' -f [double]$it.EPSS } else { '' }
                $u.VulnText = (@($it.VulnNote, $it.CVEs) | Where-Object { $_ }) -join ' | '
                if (-not $u.VulnText) { $u.VulnText = '' }
                $pending.Add($u)
            }
            elseif (-not $fillPending -and $it.Action -in 'Install', 'Upgrade') {
                $key = if ($it.Type -eq 'WindowsUpdate') { $it.Name } else { $it.Id }
                $p = $pending | Where-Object { $_.Target -eq $s.ComputerName -and $_.Key -eq $key } | Select-Object -First 1
                if ($p) { $p.Result = "$($it.Result)$(if ($it.Source -eq 'Server-Cache') { ' · aus Cache' })" }
            }
        }
    }
    if (-not $fillPending) {
        # Zeilen ohne Ergebnis nicht auf einem Zwischenstand ("sucht Updates …") stehen lassen
        $doneNames = @($summary | ForEach-Object { ($_.ComputerName -split '\.')[0] })
        foreach ($p in @($pending | Where-Object { $doneNames -contains $_.Computer -and $_.Result -match $script:RunningResultPattern })) {
            $p.Result = 'kein Ergebnis (nicht mehr angeboten oder schon installiert? Erneut scannen)'
        }
    }
    Set-PendingFilter
    Update-StatusView
    if ($fillPending -and $pending.Count) {
        $ui.Tabs.SelectedItem = $ui.TabPending
        Add-Log "$($pending.Count) ausstehende Updates/Pakete gefunden. Auswahl im Tab 'Ausstehende Updates' treffen und 'Auswahl installieren' klicken."
    }
}

function Start-UpdateRun {
    param([bool]$ScanOnly, [hashtable]$Selection)
    if ($Selection) {
        $targets = @($Selection.Keys)
    }
    else {
        $targets = @(Get-SelectedClients | ForEach-Object Target)
        if (-not $targets) { [System.Windows.MessageBox]::Show('Bitte mindestens einen Client auswählen.', 'WinDomain Toolkit') | Out-Null; return }
    }
    $reboot = $ui.CmbReboot.Text
    if (-not $ScanOnly) {
        $what = if ($Selection) { "$(@($pending | Where-Object Selected).Count) ausgewählte Updates/Pakete" } else { 'ALLE ausstehenden Updates' }
        $srvList = @($clients | Where-Object { $targets -contains $_.Target -and ($_.Role -in 'Server', 'DC' -or $_.OS -like '*Server*') } | ForEach-Object { "$($_.Name) ($($_.Role))" })
        $srvNote = if ($srvList) {
            "`n`nACHTUNG Server dabei: $($srvList -join ', ')`n" + $(if ($ui.ChkRebootSrv.IsChecked) { 'Server werden bei Bedarf AUTOMATISCH neu gestartet!' } else { 'Server werden NICHT automatisch neu gestartet (nur gemeldet).' })
        } else { '' }
        $rbText = switch ($reboot) { 'None' { 'AUS (kein Neustart, nur melden)' } 'IfRequired' { 'nur wenn nötig' } 'Force' { 'IMMER (auch ohne ausstehenden Neustart)' } default { $reboot } }
        $rbWhen = if ($reboot -eq 'None') { '' } elseif ($ui.ChkRebootAtRun.IsChecked) { "`nZeitpunkt: $(Get-RebootTime)" } else { "`nZeitpunkt: direkt nach dem Update" }
        $rbMore = if ($reboot -eq 'None') { '' } else { "`nVorwarnung für Benutzer: $((Get-Config).Reboot.DelayMinutes) Min.`nServer neu starten: $(if ($ui.ChkRebootSrv.IsChecked) { 'JA' } else { 'nein (nur melden)' })" }
        $q = "$what auf $($targets.Count) Computern installieren?`n`nComputer: $((@($targets | ForEach-Object { ($_ -split '\.')[0] }) | Select-Object -First 15) -join ', ')$(if ($targets.Count -gt 15) { ' …' })`n`nNeustart: $rbText$rbWhen$rbMore$srvNote"
        if ([System.Windows.MessageBox]::Show($q, 'WinDomain Toolkit', 'YesNo', $(if ($reboot -ne 'None') { 'Warning' } else { 'Question' }), 'No') -ne 'Yes') { return }
    }
    $shortTargets = @($targets | ForEach-Object { ($_ -split '\.')[0] })
    foreach ($c in $clients) {
        if ($targets -contains $c.Target -or $shortTargets -contains $c.Name) { $c.Status = 'Läuft …'; $c.Info = 'gestartet …' } else { $c.Status = '' }
    }
    Update-Counters
    $params = @{
        ConfigPath = $ui.TxtConfig.Text; ScanOnly = $ScanOnly; RebootMode = $reboot; PassThru = $true; Confirm = $false
        SkipWindowsUpdate = -not $ui.ChkWU.IsChecked; SkipWinget = -not $ui.ChkWinget.IsChecked
        RebootServers = [bool]$ui.ChkRebootSrv.IsChecked
    }
    if ($ui.ChkDrivers.IsChecked) { $params.IncludeDrivers = $true }
    if ($Selection) { $params.Selection = $Selection } else { $params.ComputerName = $targets }
    if (-not $ScanOnly -and $ui.ChkRebootAtRun.IsChecked -and $reboot -ne 'None') { $params.RebootAt = Get-RebootTime }
    if ($ui.ChkWol.IsChecked) { $params.WakeOnLan = $true }
    if (-not $ui.ChkCache.IsChecked) { $params.NoCache = $true }
    $state.FillPending = $ScanOnly
    $label = if ($ScanOnly) { 'Scan' } elseif ($Selection) { 'Installation der Auswahl' } else { 'Installation' }
    Start-Background -Command 'Invoke-DomainUpdate' -Params $params -Label "$label läuft auf $($targets.Count) Computern …" -OnDone $onUpdateDone -Total $targets.Count
}

# =============================================================================
# Start: lokaler Modus / OUs
# =============================================================================
function Add-LocalComputer {
    if ($clients | Where-Object { $_.Target -eq $env:COMPUTERNAME }) { return }
    $i = New-Object DUGui34.ClientItem
    $i.Name = $env:COMPUTERNAME; $i.Target = $env:COMPUTERNAME
    $i.OS = (Get-CimInstance Win32_OperatingSystem).Caption
    $i.Role = if ($i.OS -like '*Server*') { 'Server' } else { 'Client' }
    $i.Online = 'lokal'
    $clients.Add($i)
}

if ($Local) {
    $window.Title = "WinDomain Toolkit v$guiVersion – Standalone ($env:COMPUTERNAME)"
    Add-LocalComputer
    Add-Log 'Standalone-Modus: Updates werden direkt auf diesem Computer installiert (kein AD/WinRM nötig). Erst "Scannen", dann im Tab 2 auswählen.'
}
else {
    try {
        $cfg = Get-Config
        if ($cfg.Targets.SearchBase) { $ui.CmbOU.Text = $cfg.Targets.SearchBase }
        $ui.CmbKind.SelectedIndex = switch ($cfg.Targets.Type) { 'Servers' { 1 } 'All' { 2 } default { 0 } }
        Import-Module ActiveDirectory -ErrorAction Stop -Verbose:$false
        Get-ADOrganizationalUnit -Filter * -Properties CanonicalName |
            Sort-Object CanonicalName | ForEach-Object { [void]$ui.CmbOU.Items.Add($_.DistinguishedName) }
    }
    catch { Add-Log "Hinweis: Kein AD verfügbar ($($_.Exception.Message)). Clients über 'Rechner hinzufügen…' oder 'Dieser Computer' wählen." }
}

# =============================================================================
# Ereignisse Tab 1
# =============================================================================
$ui.BtnEditConfig.Add_Click({ Start-Process notepad.exe -ArgumentList "`"$($ui.TxtConfig.Text)`"" })

$ui.BtnLoad.Add_Click({
    try {
        Set-Busy $true 'Lade Clients aus dem AD …'; Invoke-UiRefresh
        $t = (Get-Config).Targets
        $kind = $ui.CmbKind.SelectedItem.Tag
        $list = @(Get-DUTargetComputer -SearchBase $ui.CmbOU.Text -LdapFilter $t.LdapFilter -Type $kind `
                    -MaxLastLogonDays $t.MaxLastLogonDays -ExcludeComputers $t.ExcludeComputers)
        $clients.Clear()
        foreach ($c in $list) {
            $i = New-Object DUGui34.ClientItem
            $i.Name = $c.Name; $i.Target = $c.DNSHostName; $i.OS = $c.OperatingSystem; $i.Role = $c.Role
            if ($i.Role -ne 'Client') { $i.Selected = $false }   # Server bewusst einzeln anhaken
            $i.LastLogon = if ($c.LastLogonDate) { $c.LastLogonDate.ToString('dd.MM.yyyy HH:mm') } else { '' }
            $clients.Add($i)
        }
        $srv = @($list | Where-Object Role -ne 'Client').Count
        Add-Log "$($list.Count) Computer geladen aus '$($ui.CmbOU.Text)' ($($ui.CmbKind.Text)).$(if ($srv) { " Davon $srv Server/DC - diese sind NICHT vorausgewählt." })"
        Set-Busy $false "$($list.Count) Clients geladen."
    }
    catch { Set-Busy $false 'Fehler.'; Add-Log "FEHLER: $($_.Exception.Message)" }
})

$ui.BtnLocal.Add_Click({ Add-LocalComputer })

$ui.BtnManual.Add_Click({
    Add-Type -AssemblyName Microsoft.VisualBasic
    $in = [Microsoft.VisualBasic.Interaction]::InputBox('Rechnernamen, getrennt durch Komma oder Leerzeichen:', 'Rechner hinzufügen', '')
    foreach ($n in ($in -split '[,;\s]+' | Where-Object { $_ })) {
        if ($clients | Where-Object { $_.Name -eq $n }) { continue }
        $i = New-Object DUGui34.ClientItem
        $i.Name = $n; $i.Target = $n; $i.OS = '(manuell)'
        $clients.Add($i)
    }
})

function Invoke-ReachCheck {
    $remote = @($clients | Where-Object { $_.Online -ne 'lokal' } | ForEach-Object Target)
    if (-not $remote) { return }
    Set-Busy $true 'Prüfe WinRM-Erreichbarkeit …'; Invoke-UiRefresh
    try {
        $res = Test-DUReachability -ComputerName $remote -Port (Get-Config).Execution.WinRMPort
        $newOnline = @()
        foreach ($r in $res) {
            $c = Find-Client $r.ComputerName
            if ($c) {
                if ($r.Reachable -and $c.Online -eq 'nein') { $newOnline += $c.Name }
                $c.Online = if ($r.Reachable) { 'ja' } else { 'nein' }
                if (-not $r.Reachable) { $c.Info = $r.Reason }
                else {
                    if ($c.Info -match 'Zeitüberschreitung|geschlossen|nicht auflösbar|nicht erreichbar|WinRM:') { $c.Info = '' }
                    if ($c.Worker -like 'Fehler: nicht erreichbar*') { $c.Worker = '' }
                }
            }
        }
        $groups = $res | Where-Object { -not $_.Reachable } | Group-Object Reason
        foreach ($g in $groups) { Add-Log ("  {0,3} x {1}" -f $g.Count, $g.Name) }
        $on = @($res | Where-Object Reachable).Count
        $stamp = Get-Date -Format 'HH:mm'
        Add-Log "$stamp Erreichbarkeit: $on von $($res.Count) erreichbar.$(if ($newOnline) { ' NEU erreichbar: ' + ($newOnline -join ', ') })"
        Set-Busy $false "$stamp  $on von $($res.Count) erreichbar."
    }
    catch { Set-Busy $false 'Fehler.'; Add-Log "FEHLER: $($_.Exception.Message)" }
}
$ui.BtnPing.Add_Click({ Invoke-ReachCheck })
$pingTimer = New-Object System.Windows.Threading.DispatcherTimer
$pingTimer.Interval = [TimeSpan]::FromMinutes(5)
$pingTimer.Add_Tick({ if (-not $state.PS) { Invoke-ReachCheck } })
$ui.ChkAutoPing.Add_Checked({ $ui.TglAutoPing.IsChecked = $true; $pingTimer.Start(); Add-Log 'Automatische Prüfung alle 5 Minuten ist an.'; Invoke-ReachCheck })
$ui.ChkAutoPing.Add_Unchecked({ $ui.TglAutoPing.IsChecked = $false; $pingTimer.Stop(); Add-Log 'Automatische Prüfung aus.' })
# Schalter in der Fußzeile: steuert denselben Menüpunkt (beide bleiben synchron)
$ui.TglAutoPing.IsChecked = [bool]$ui.ChkAutoPing.IsChecked
$ui.TglAutoPing.Add_Click({ $ui.ChkAutoPing.IsChecked = [bool]$this.IsChecked })

$ui.BtnAll.Add_Click({ foreach ($c in $clients) { $c.Selected = $true } })
$ui.BtnNone.Add_Click({ foreach ($c in $clients) { $c.Selected = $false } })
$ui.BtnOnline.Add_Click({ foreach ($c in $clients) { $c.Selected = ($c.Online -in 'ja', 'lokal') } })

$ui.BtnScan.Add_Click({ try { Start-UpdateRun -ScanOnly $true } catch { Add-Log "GUI-FEHLER beim Start: $($_.Exception.Message)"; Set-Busy $false 'Start fehlgeschlagen.' } })
$ui.BtnInstall.Add_Click({ try { Start-UpdateRun -ScanOnly $false } catch { Add-Log "GUI-FEHLER beim Start: $($_.Exception.Message)"; Set-Busy $false 'Start fehlgeschlagen.' } })
$ui.BtnCancel.Add_Click({ try {
    if (-not $state.PS) { return }
    $t = @($state.RunTargets | Where-Object { $_ })
    $ans = 'No'
    if ($t -and $state.Command -eq 'Invoke-DomainUpdate') {
        $q = "Lauf abbrechen?`n`nJa = auch auf den Zielrechnern beenden ($($t.Count): $(@($t | Select-Object -First 5) -join ', ')$(if ($t.Count -gt 5) { ' …' })).`n   Der Worker-Task und winget werden gestoppt. Eine bereits laufende Windows-Update-Installation führt Windows selbst sicher zu Ende oder rollt sie zurück.`n`nNein = nur hier abbrechen, die Zielrechner arbeiten zu Ende.`n`nAbbrechen = weiterlaufen lassen."
        $ans = [string][System.Windows.MessageBox]::Show($q, 'Lauf abbrechen', 'YesNoCancel', 'Question', 'Cancel')
        if ($ans -eq 'Cancel') { return }
    }
    $state.StopRequested = Get-Date
    if ($ans -eq 'Yes') {
        Add-Log "Abbruch angefordert – beende den Worker auf $($t.Count) Zielrechnern …"
        Start-Detached -Command 'Stop-DUWorkerRun' -Params @{ ComputerName = $t; ConfigPath = $ui.TxtConfig.Text; Confirm = $false } -Label 'Breche Worker auf den Zielrechnern ab …'
    } else { Add-Log 'Abbruch angefordert. Bereits gestartete Worker auf den Clients laufen dort zu Ende.' }
    Stop-RunProcess $state.PS   # beendet den Hintergrundprozess sofort; die Anzeige räumt der Zeitgeber auf
} catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.BtnReport.Add_Click({ Start-Process (Join-Path $state.ReportDir 'Report.html') })
$ui.BtnFolder.Add_Click({ Start-Process explorer.exe -ArgumentList "`"$($state.ReportDir)`"" })

# --- Worker-Verteilung ------------------------------------------------------------
function Get-WorkerTargets {
    $t = @(Get-SelectedClients | ForEach-Object Target)
    if (-not $t) { [System.Windows.MessageBox]::Show('Bitte mindestens einen Client auswählen.', 'WinDomain Toolkit') | Out-Null }
    $t
}
$onWorkerDeploy = {
    param($out)
    foreach ($r in $out) {
        $c = Find-Client $r.ComputerName
        if ($c) { $c.Worker = if ($r.Action -eq 'Failed') { "Fehler: $($r.Error)$(if ($r.Hint) { " -> $($r.Hint)" })" } else { "v$($r.Version) $($r.Action) | $($r.Schedule)" } }
    }
    $bad = @($out | Where-Object Action -eq 'Failed')
    if ($bad) {
        $txt = (@($bad | Select-Object -First 15 | ForEach-Object { "$(($_.ComputerName -split '\.')[0]): $($_.Error)$(if ($_.Hint) { "`n   -> $($_.Hint)" })" })) -join "`n"
        $q = "Worker auf $($bad.Count) von $(@($out).Count) Rechnern nicht installiert (nach automatischer Wiederholung):`n`n$txt`n`nJetzt die Clientprüfung für diese Rechner öffnen? Sie zeigt die Ursache je Punkt und kann vieles selbst reparieren.`n`nTipp: Einrichtung > Worker > 'Automatisch per Gruppenrichtlinie verteilen' braucht kein WinRM und repariert den Worker täglich selbst."
        if ([System.Windows.MessageBox]::Show($q, 'Worker verteilen', 'YesNo', 'Warning', 'Yes') -eq 'Yes') { Start-ClientCheck @($bad | ForEach-Object ComputerName) }
    }
}
$onWorkerStatus = {
    param($out)
    foreach ($r in $out) {
        $c = Find-Client $r.ComputerName
        if (-not $c) { continue }
        $c.Worker = if (-not $r.Reachable) { 'nicht erreichbar' } elseif (-not $r.Installed) { 'nicht installiert' } else {
            $next = if ($r.NextRun) { ([datetime]$r.NextRun).ToString('dd.MM. HH:mm') } else { '-' }
            "v$($r.Version)$(if (-not $r.UpToDate) { ' (veraltet)' }) | nächster Lauf $next | $($r.LastResultStatus)"
        }
    }
}
$ui.BtnWDeploy.Add_Click({
    $t = Get-WorkerTargets; if (-not $t) { return }
    Start-Background -Command 'Install-DUWorker' -Params @{ ComputerName = $t; ConfigPath = $ui.TxtConfig.Text } `
        -Label "Verteile Worker auf $($t.Count) Computer …" -OnDone $onWorkerDeploy
})
$ui.BtnWStatus.Add_Click({
    $t = Get-WorkerTargets; if (-not $t) { return }
    Start-Background -Command 'Get-DUWorkerStatus' -Params @{ ComputerName = $t; ConfigPath = $ui.TxtConfig.Text } `
        -Label "Frage Worker-Status von $($t.Count) Computern ab …" -OnDone $onWorkerStatus
})
$ui.BtnWRemove.Add_Click({
    $t = Get-WorkerTargets; if (-not $t) { return }
    if ([System.Windows.MessageBox]::Show("Worker und geplanten Task von $($t.Count) Computern entfernen?", 'WinDomain Toolkit', 'YesNo', 'Warning') -ne 'Yes') { return }
    Start-Background -Command 'Uninstall-DUWorker' -Params @{ ComputerName = $t; ConfigPath = $ui.TxtConfig.Text; Confirm = $false } `
        -Label "Entferne Worker von $($t.Count) Computern …" -OnDone $onWorkerDeploy
})
$ui.BtnWPublish.Add_Click({
    try {
        $path = (Get-Config).Deployment.PackageShare
        if (-not $path) {
            Add-Type -AssemblyName Microsoft.VisualBasic
            $path = [Microsoft.VisualBasic.Interaction]::InputBox('Freigabe für das Client-Paket (z. B. \\SRV01\DomainUpdate$\Client):', 'Paket auf Freigabe', '')
        }
        if (-not $path) { return }
        Publish-DUWorkerPackage -Path $path -ConfigPath $ui.TxtConfig.Text | Out-Null
        Add-Log "Client-Paket veröffentlicht: $path  (per GPO-Startskript Install-DUClient.cmd ausführen lassen)"
    }
    catch { Add-Log "FEHLER: $($_.Exception.Message)" }
})
$onImportDone = {
    param($summary)
    foreach ($s in $summary) {
        $c = Find-Client $s.ComputerName
        if (-not $c) {
            $c = New-Object DUGui34.ClientItem
            $c.Name = $s.ComputerName; $c.Target = $s.ComputerName; $c.OS = $s.OS; $c.Selected = $false
            $clients.Add($c)
        }
        $c.Status = ConvertTo-GuiStatus $s.Status
        $c.Info = "geplanter Lauf $($s.End): WU $($s.WU_Installed)/$($s.WU_Found), winget $($s.Winget_Upgraded)/$($s.Winget_Found) $($s.Error)"
    }
}
$ui.BtnWImport.Add_Click({
    Start-Background -Command 'Import-DUResult' -Params @{ ConfigPath = $ui.TxtConfig.Text; PassThru = $true } `
        -Label 'Lese Ergebnisse von der Freigabe …' -OnDone $onImportDone
})

# --- WinRM aktivieren -------------------------------------------------------------
$ui.TxtMgmtIP.Text = (@(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notlike '169.254*' -and $_.IPAddress -ne '127.0.0.1' } | ForEach-Object IPAddress) -join ',')
function Get-MgmtIP { @($ui.TxtMgmtIP.Text -split '[,; ]+' | Where-Object { $_ }) }
$onWinRMDone = {
    param($out)
    foreach ($r in $out) {
        $c = Find-Client $r.ComputerName
        if (-not $c) { continue }
        $c.Online = if ($r.WinRM) { 'ja' } else { 'nein' }
        $c.Info = if ($r.WinRM) { 'WinRM aktiviert' } else { "WinRM: $($r.Step) / $($r.Reason)" }
    }
}
$ui.BtnRGpo.Add_Click({
    $ou = $ui.CmbOU.Text
    if (-not $ou) { [System.Windows.MessageBox]::Show('Bitte oben eine OU wählen. Die GPO wird mit dieser OU verknüpft.', 'WinDomain Toolkit') | Out-Null; return }
    $ips = Get-MgmtIP
    if (-not $ips) { [System.Windows.MessageBox]::Show('Bitte die IP-Adresse(n) des Update-Servers eintragen.', 'WinDomain Toolkit') | Out-Null; return }
    $q = "GPO 'DomainUpdate - WinRM fuer Update-Server' anlegen/aktualisieren und mit`n$ou`nverknüpfen?`n`nWinRM-Dienst automatisch, Listener an, Firewall TCP 5985 nur von: $($ips -join ', ')`n`nZusätzlich eine einmalige Aufgabe, die WinRM ohne Neustart einschaltet. Die Clients holen sich das beim nächsten Gruppenrichtlinien-Update (automatisch alle 90-120 Minuten)."
    if ([System.Windows.MessageBox]::Show($q, 'WinDomain Toolkit', 'YesNo', 'Question') -ne 'Yes') { return }
    Start-Background -Command 'Enable-DUWinRMGpo' -Params @{ TargetOU = $ou; ManagementIP = $ips; Confirm = $false } -Label 'Lege WinRM-GPO an …' -OnDone $null
})
$ui.BtnRRemote.Add_Click({
    $t = @(Get-SelectedClients | Where-Object { $_.Online -ne 'ja' } | ForEach-Object Target)
    if (-not $t) { [System.Windows.MessageBox]::Show('Keine angehakten Clients ohne WinRM. (Clients mit Erreichbar = ja werden übersprungen.)', 'WinDomain Toolkit') | Out-Null; return }
    $q = "WinRM jetzt auf $($t.Count) Clients per WMI/DCOM einschalten?`nFirewall 5985 nur von: $((Get-MgmtIP) -join ', ')"
    if ([System.Windows.MessageBox]::Show($q, 'WinDomain Toolkit', 'YesNo', 'Question') -ne 'Yes') { return }
    Start-Background -Command 'Enable-DUWinRMRemote' -Params @{ ComputerName = $t; ManagementIP = (Get-MgmtIP) } `
        -Label "Aktiviere WinRM auf $($t.Count) Clients …" -OnDone $onWinRMDone
})
$ui.BtnRLocal.Add_Click({
    if ([System.Windows.MessageBox]::Show("WinRM auf diesem Rechner ($env:COMPUTERNAME) einschalten?", 'WinDomain Toolkit', 'YesNo', 'Question') -ne 'Yes') { return }
    Start-Background -Command 'Enable-DUWinRMRemote' -Params @{ ComputerName = @($env:COMPUTERNAME); ManagementIP = (Get-MgmtIP); WaitSeconds = 2 } `
        -Label 'Aktiviere WinRM lokal …' -OnDone $onWinRMDone
})

# =============================================================================
# Ereignisse Tab 2
# =============================================================================
$ui.TxtFilter.Add_TextChanged({ Set-PendingFilter })
$ui.CmbType.Add_SelectionChanged({ $window.Dispatcher.BeginInvoke([action] { Set-PendingFilter }) | Out-Null })
$ui.BtnPAll.Add_Click({ foreach ($i in @($pendingView | ForEach-Object { $_ })) { $i.Selected = $true }; Update-PendingCount })
$ui.BtnPNone.Add_Click({ foreach ($i in @($pendingView | ForEach-Object { $_ })) { $i.Selected = $false }; Update-PendingCount })
$ui.BtnPSec.Add_Click({
    foreach ($i in @($pendingView | ForEach-Object { $_ })) {
        $i.Selected = ($i.Severity -in 'Critical', 'Important') -or ($i.Categories -match 'Security|Sicherheit|Critical|Kritisch|Definition')
    }
    Update-PendingCount
})
$ui.BtnPRowsOn.Add_Click({ foreach ($i in @($ui.GridPending.SelectedItems)) { $i.Selected = $true }; Update-PendingCount })
$ui.BtnPRowsOff.Add_Click({ foreach ($i in @($ui.GridPending.SelectedItems)) { $i.Selected = $false }; Update-PendingCount })
$ui.GridPending.Add_CurrentCellChanged({ Update-PendingCount })

$ui.BtnInstallSel.Add_Click({
    $sel = @($pending | Where-Object Selected)
    if (-not $sel) { [System.Windows.MessageBox]::Show('Keine Updates ausgewählt. Bitte zuerst scannen und auswählen.', 'WinDomain Toolkit') | Out-Null; return }
    $selection = @{}
    foreach ($g in $sel | Group-Object Target) {
        $selection[$g.Name] = @{
            WindowsUpdate = @($g.Group | Where-Object Type -eq 'WindowsUpdate' | ForEach-Object Key)
            Winget        = @($g.Group | Where-Object Type -eq 'Winget'        | ForEach-Object Key)
            Chocolatey    = @($g.Group | Where-Object Type -eq 'Chocolatey'    | ForEach-Object Key)
        }
    }
    try {
        Start-UpdateRun -ScanOnly $false -Selection $selection
        if ($state.PS) { foreach ($i in $sel) { $i.Result = 'wartet …' } }
    } catch { Add-Log "GUI-FEHLER beim Start: $($_.Exception.Message)"; Set-Busy $false 'Start fehlgeschlagen.' }
})


# ---------------------------------------------------------------------------
# Neustart-Termin (auch Server)
# ---------------------------------------------------------------------------
function Get-RebootTime {
    $t = $ui.TxtRebootTime.Text.Trim()
    if ($t -notmatch '^([01]?\d|2[0-3]):[0-5]\d$') { throw "Uhrzeit '$t' ungültig (Format HH:mm, z. B. 22:00)." }
    if ($ui.DpReboot.SelectedDate) { return '{0} {1}' -f $ui.DpReboot.SelectedDate.Value.ToString('dd.MM.yyyy'), $t }
    $t
}
$ui.BtnRbSet.Add_Click({ try {
    $sel = @(Get-SelectedClients)
    if (-not $sel) { [System.Windows.MessageBox]::Show('Bitte mindestens einen Computer anhaken.', 'WinDomain Toolkit') | Out-Null; return }
    $when = Get-RebootTime
    $warn = 0; if (-not [int]::TryParse($ui.TxtRebootWarn.Text, [ref]$warn) -or $warn -lt 0) { throw 'Vorwarnung: bitte Minuten als Zahl angeben.' }
    $srv = @($sel | Where-Object { $_.Role -in 'Server', 'DC' -or $_.OS -like '*Server*' } | ForEach-Object Name)
    $repeat = [string]$ui.CmbRbRepeat.SelectedItem.Tag; $action = [string]$ui.CmbRbAction.SelectedItem.Tag
    $what = if ($action -eq 'Shutdown') { 'Herunterfahren' } else { 'Neustart' }
    if ($repeat -ne 'Once' -and -not $ui.DpReboot.SelectedDate -and $repeat -eq 'Weekly') { throw 'Für "wöchentlich" bitte ein Datum wählen (der Wochentag des Datums gilt).' }
    $rpText = switch ($repeat) { 'Daily' { 'täglich' } 'Weekly' { "wöchentlich ($((Get-Date $ui.DpReboot.SelectedDate.Value).ToString('dddd')))" } default { 'einmalig' } }
    $q = "$what planen für $($sel.Count) Computer`n`nComputer: $((@($sel | ForEach-Object Name) | Select-Object -First 15) -join ', ')$(if ($sel.Count -gt 15) { ' …' })`nAktion: $what`nTermin: $when$(if ($when -match '^\d{1,2}:\d{2}$') { ' (nächstes Vorkommen)' })`nWiederholung: $rpText`nVorwarnung: $warn Min.`nNur wenn nötig: $(if ($ui.ChkRebootOnlyReq.IsChecked) { 'ja' } else { 'NEIN, in jedem Fall' })"
    if ($srv) { $q += "`n`nACHTUNG, Server dabei: $($srv -join ', ')" }
    $q += "`n`nAlle Einstellungen so übernehmen?"
    if ([System.Windows.MessageBox]::Show($q, 'WinDomain Toolkit', 'YesNo', 'Warning', 'No') -ne 'Yes') { return }
    Start-Background -Command 'Set-DURebootSchedule' -Params @{ ComputerName = @($sel.Target); At = $when; WarnMinutes = $warn; Repeat = $repeat; Action = $action
        OnlyIfRequired = [bool]$ui.ChkRebootOnlyReq.IsChecked; ConfigPath = $ui.TxtConfig.Text; Confirm = $false } `
        -Label "Plane $what ($when, $rpText) auf $($sel.Count) Computern …"
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.BtnRbGet.Add_Click({ try {
    $sel = @(Get-SelectedClients)
    if (-not $sel) { [System.Windows.MessageBox]::Show('Bitte mindestens einen Computer anhaken.', 'WinDomain Toolkit') | Out-Null; return }
    Start-Background -Command 'Get-DURebootSchedule' -Params @{ ComputerName = @($sel.Target); ConfigPath = $ui.TxtConfig.Text } `
        -Label "Frage Neustart-Termine von $($sel.Count) Computern ab …"
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.BtnRbClear.Add_Click({ try {
    $sel = @(Get-SelectedClients)
    if (-not $sel) { [System.Windows.MessageBox]::Show('Bitte mindestens einen Computer anhaken.', 'WinDomain Toolkit') | Out-Null; return }
    if ([System.Windows.MessageBox]::Show("Geplante Neustarts auf $($sel.Count) Computern abbrechen?`n(Auch ein laufender Countdown und ein Neustart, der auf eine Installation wartet, werden gestoppt.)", 'WinDomain Toolkit', 'YesNo', 'Question') -ne 'Yes') { return }
    Start-Background -Command 'Clear-DURebootSchedule' -Params @{ ComputerName = @($sel.Target); Confirm = $false } `
        -Label "Breche geplante Neustarts auf $($sel.Count) Computern ab …"
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })

# Läuft gerade eine Installation?
$ui.BtnActivity.Add_Click({ try {
    $sel = @(Get-SelectedClients)
    if (-not $sel) { [System.Windows.MessageBox]::Show('Bitte mindestens einen Computer anhaken.', 'WinDomain Toolkit') | Out-Null; return }
    foreach ($c in $sel) { $c.Activity = 'prüfe …' }
    Start-Background -Command 'Get-DUInstallActivity' -Params @{ ComputerName = @($sel.Target) } -Label "Prüfe laufende Installationen auf $($sel.Count) Computern …"
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })


# ---------------------------------------------------------------------------
# Menü, Kontextmenü, Verlauf & Sperren
# ---------------------------------------------------------------------------
function Show-Input([string]$Prompt, [string]$Title, [string]$Default = '') {
    Add-Type -AssemblyName Microsoft.VisualBasic
    [Microsoft.VisualBasic.Interaction]::InputBox($Prompt, $Title, $Default)
}
function Update-ConfigLabel { $ui.TxtConfigShow.Text = "Konfiguration: $($ui.TxtConfig.Text)" }
Update-ConfigLabel
$ui.MnuPickConfig.Add_Click({
    $dlg = New-Object Microsoft.Win32.OpenFileDialog
    $dlg.Filter = 'DomainUpdate-Konfiguration (*.psd1)|*.psd1'; $dlg.InitialDirectory = Split-Path $ui.TxtConfig.Text
    if ($dlg.ShowDialog()) { $ui.TxtConfig.Text = $dlg.FileName; Update-ConfigLabel; Update-BlockedList; Add-Log "Konfiguration: $($dlg.FileName)" }
})
$ui.MnuReports.Add_Click({ try { $d = (Get-Config).Reporting.OutputPath; New-Item -ItemType Directory $d -Force | Out-Null; Start-Process explorer.exe -ArgumentList "`"$d`"" } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuExit.Add_Click({ $window.Close() })
$ui.MnuReadme.Add_Click({ $r = Join-Path $scriptDir 'README.md'; if (Test-Path $r) { Start-Process notepad.exe -ArgumentList "`"$r`"" } })
$ui.MnuMgmtIP.Add_Click({
    $v = Show-Input 'Von welchen IP-Adressen darf WinRM (Port 5985) auf die Clients zugreifen? Kommagetrennt, z. B. 192.168.1.3' 'Erlaubte Server-IPs' $ui.TxtMgmtIP.Text
    if ($v) { $ui.TxtMgmtIP.Text = $v; Add-Log "Erlaubte Server-IPs: $v" }
})
$ui.MnuVulnInfo.Add_Click({
    [System.Windows.MessageBox]::Show(("P1 Sofort: schließt eine Lücke aus dem CISA-KEV-Katalog (wird nachweislich aktiv ausgenutzt).`n`n" +
        "P2 Hoch: EPSS-Wahrscheinlichkeit einer Ausnutzung in 30 Tagen ab 10 %, MSRC 'Critical' oder Third-Party-Produkt mit aktiv ausgenutzten Lücken in den letzten 12 Monaten.`n`n" +
        "P3 Mittel: MSRC 'Important' oder EPSS ab 1 %.`n`nP4 Niedrig: alles andere.`n`nQuellen: CISA KEV, FIRST EPSS (Internet vom Update-Server nötig, Proxy in der Konfiguration)."), 'Priorität') | Out-Null
})
$ui.MnuKev.Add_Click({ Start-Background -Command 'Update-DUVulnFeed' -Params @{ ConfigPath = $ui.TxtConfig.Text; Force = $true } -Label 'Lade KEV-Katalog …' })
$ui.MnuResetCache.Add_Click({ try {
    $sel = @(Get-SelectedClients); if (-not $sel) { Add-Log 'Bitte Computer anhaken.'; return }
    if ([System.Windows.MessageBox]::Show("Update-Cache auf $($sel.Count) Computern leeren?`n`nDienste werden kurz gestoppt, SoftwareDistribution und catroot2 umbenannt. Danach bitte erneut scannen.", 'Reparatur', 'YesNo', 'Question') -ne 'Yes') { return }
    Start-Background -Command 'Reset-DUUpdateCache' -Params @{ ComputerName = @($sel.Target); Confirm = $false } -Label "Leere Update-Cache auf $($sel.Count) Computern …"
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })

# --- Sperrliste ---
$blocked = New-Object 'System.Collections.ObjectModel.ObservableCollection[DUGui34.BlockRow]'
$ui.GridBlocked.ItemsSource = $blocked
function Update-BlockedList {
    $blocked.Clear()
    try {
        foreach ($b in @(Get-DUBlockedUpdate -ConfigPath $ui.TxtConfig.Text)) {
            $r = New-Object DUGui34.BlockRow; $r.Id = $b.Id; $r.Type = $b.Type; $r.Name = $b.Name; $r.Reason = $b.Reason; $r.BlockedAt = $b.BlockedAt
            $blocked.Add($r)
        }
    } catch { Add-Log "FEHLER Sperrliste: $($_.Exception.Message)" }
}
function Invoke-Block([string]$Id, [string]$Name) {
    $reason = Show-Input "Grund für die Sperre von $Id (optional):" 'Zentral sperren' ''
    $hide = @(Get-SelectedClients | ForEach-Object Target)
    Block-DUUpdate -Id $Id -Name $Name -Reason $reason -ConfigPath $ui.TxtConfig.Text | Out-Null
    Add-Log "Gesperrt: $Id. Wird bei den nächsten Läufen auf keinem Computer mehr installiert (auch nicht vom geplanten Worker, nach 'Worker verteilen')."
    Update-BlockedList
}
$ui.MnuBlockKB.Add_Click({ try {
    $id = Show-Input 'KB-Nummer (z. B. KB5034441) oder winget-Id (z. B. Mozilla.Firefox):' 'Update / Paket sperren' ''
    if ($id) { Invoke-Block $id.Trim() '' }
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.BtnBAdd.Add_Click({ $ui.MnuBlockKB.RaiseEvent((New-Object System.Windows.RoutedEventArgs ([System.Windows.Controls.MenuItem]::ClickEvent))) })
$ui.BtnBRemove.Add_Click({ try {
    foreach ($b in @($ui.GridBlocked.SelectedItems)) { Unblock-DUUpdate -Id $b.Id -ConfigPath $ui.TxtConfig.Text | Out-Null; Add-Log "Sperre aufgehoben: $($b.Id)" }
    Update-BlockedList
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.BtnPBlock.Add_Click({ try {
    $rows = @($ui.GridPending.SelectedItems)
    if (-not $rows) { Add-Log 'Bitte im Tab 2 Zeilen markieren (anklicken, mit Strg/Umschalt mehrere).'; return }
    foreach ($g in $rows | Group-Object { if ($_.Type -eq 'WindowsUpdate') { $_.Id } else { $_.Id } }) {
        $f = $g.Group[0]
        $id = if ($f.Type -eq 'WindowsUpdate') { (([string]$f.Id) -split ',')[0] } else { $f.Id }
        if (-not $id) { Add-Log "Keine KB-Nummer bei '$($f.Name)' - kann nicht gesperrt werden."; continue }
        Invoke-Block $id $f.Name
        foreach ($p in @($pending | Where-Object { $_.Id -eq $f.Id })) { $p.Selected = $false; $p.Result = 'gesperrt' }
    }
    Update-PendingCount
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.BtnPPrio.Add_Click({ foreach ($i in @($pendingView | ForEach-Object { $_ })) { $i.Selected = $i.Priority -in 'P1 Sofort', 'P2 Hoch' }; Update-PendingCount })
$ui.CmbPrio.Add_SelectionChanged({ $window.Dispatcher.BeginInvoke([action] { Set-PendingFilter }) | Out-Null })

# --- Verlauf ---
$history = New-Object 'System.Collections.ObjectModel.ObservableCollection[DUGui34.HistoryRow]'
$ui.GridHistory.ItemsSource = $history
$historyView = [System.Windows.Data.CollectionViewSource]::GetDefaultView($history)
function Set-HistoryFilter {
    $txt = $ui.TxtHFilter.Text; $onlyFail = [bool]$ui.ChkHFailed.IsChecked
    $historyView.Filter = [Predicate[object]] {
        param($h)
        if ($onlyFail -and $h.Result -notin 'Failed', 'Aborted' -and $h.Result -notlike 'Failed*') { return $false }
        if (-not $txt) { return $true }
        "$($h.ComputerName) $($h.Title) $($h.KB) $($h.Result)" -like "*$txt*"
    }.GetNewClosure()
    $ui.TxtHCount.Text = "$(@($historyView | ForEach-Object { $_ }).Count) von $($history.Count) Einträgen"
}
$onHistoryDone = {
    param($rows)
    $history.Clear()
    foreach ($x in $rows) {
        if (-not $x.Title) { continue }
        $h = New-Object DUGui34.HistoryRow
        $h.ComputerName = $x.ComputerName; $h.Date = $x.Date; $h.Source = $x.Source; $h.Title = $x.Title; $h.KB = $x.KB
        $h.Operation = $x.Operation; $h.Result = $x.Result; $h.HResult = $x.HResult
        $c = Find-Client $x.ComputerName; $h.Target = if ($c) { $c.Target } else { $x.ComputerName }
        $history.Add($h)
    }
    Set-HistoryFilter
    $ui.Tabs.SelectedItem = $ui.TabHistory
}
function Start-HistoryLoad {
    $sel = @(Get-SelectedClients); if (-not $sel) { Add-Log 'Bitte Computer anhaken.'; return }
    Start-Background -Command 'Get-DUUpdateHistory' -Params @{ ComputerName = @($sel.Target); ConfigPath = $ui.TxtConfig.Text; Max = 200 } `
        -Label "Lade Update-Verlauf von $($sel.Count) Computern …" -OnDone $onHistoryDone
}
$ui.MnuHistory.Add_Click({ try { Start-HistoryLoad } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.BtnHLoad.Add_Click({ try { Start-HistoryLoad } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.TxtHFilter.Add_TextChanged({ Set-HistoryFilter })
$ui.ChkHFailed.Add_Click({ Set-HistoryFilter })
function Start-Uninstall([string]$KB, [string[]]$Targets) {
    if ($KB -notmatch '^KB\d+$') { throw "Keine gültige KB-Nummer: '$KB'" }
    $q = "$KB auf $($Targets.Count) Computer(n) deinstallieren?`n$($Targets -join ', ')`n`nEs erfolgt kein automatischer Neustart. Zusätzlich zentral sperren, damit es nicht wieder installiert wird?"
    $a = [System.Windows.MessageBox]::Show($q, 'Update deinstallieren', 'YesNoCancel', 'Warning')
    if ($a -eq 'Cancel') { return }
    Start-Background -Command 'Uninstall-DUUpdate' -Params @{ ComputerName = $Targets; KB = $KB; AlsoBlock = ($a -eq 'Yes'); ConfigPath = $ui.TxtConfig.Text; Confirm = $false } `
        -Label "Deinstalliere $KB auf $($Targets.Count) Computern …" -OnDone { Update-BlockedList }
}
$ui.BtnHUninstall.Add_Click({ try {
    $rows = @($ui.GridHistory.SelectedItems | Where-Object { $_.KB -match '^KB\d+$' })
    if (-not $rows) { Add-Log 'Bitte im Verlauf eine Zeile mit KB-Nummer markieren.'; return }
    $kbs = @($rows | ForEach-Object KB | Sort-Object -Unique)
    if ($kbs.Count -gt 1) { Add-Log 'Bitte nur ein KB auf einmal markieren (gerne auf mehreren Computern).'; return }
    Start-Uninstall $kbs[0] @($rows | ForEach-Object Target | Sort-Object -Unique)
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.BtnHBlock.Add_Click({ try {
    $r = @($ui.GridHistory.SelectedItems)[0]; if (-not $r) { Add-Log 'Bitte eine Zeile markieren.'; return }
    if ($r.KB) { Invoke-Block $r.KB $r.Title }
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuUninstallKB.Add_Click({ try {
    $sel = @(Get-SelectedClients); if (-not $sel) { Add-Log 'Bitte Computer anhaken.'; return }
    $kb = Show-Input "Welches Update auf $($sel.Count) angehakten Computer(n) deinstallieren? (z. B. KB5048667)" 'Update deinstallieren' ''
    if ($kb) { Start-Uninstall $kb.Trim().ToUpper() @($sel.Target) }
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })

# --- Kontextmenü der Computerliste (rechte Maustaste) ---
$ctxItems = [ordered]@{
    'Angehakte: Läuft gerade eine Installation?' = 'BtnActivity'; 'Angehakte: Update-Verlauf' = 'MnuHistory'; 'Angehakte: Update-Cache leeren' = 'MnuResetCache'
    'Angehakte: Neustart planen' = 'BtnRbSet'; 'Angehakte: Geplante Neustarts anzeigen' = 'BtnRbGet'; 'Angehakte: Geplante Neustarts abbrechen' = 'BtnRbClear'
    'Angehakte: Worker-Status' = 'BtnWStatus'
    'Angehakte: jetzt neu starten …' = 'MnuRestartNow'; 'Angehakte: jetzt herunterfahren …' = 'MnuShutdownNow'; 'Angehakte: aufwecken (WoL)' = 'MnuWol'
    'Angehakte: Software installieren …' = 'MnuSwInstall'; 'Angehakte: Software deinstallieren …' = 'MnuSwUninstall'
}
$ctx = New-Object System.Windows.Controls.ContextMenu; $ui.GridClients.ContextMenu = $ctx; $ui.CtxClients = $ctx
$miMark = New-Object System.Windows.Controls.MenuItem; $miMark.Header = 'Markierte Zeilen anhaken (nur diese)'
$miMark.Add_Click({ foreach ($c in $clients) { $c.Selected = $false }; foreach ($c in @($ui.GridClients.SelectedItems)) { $c.Selected = $true } })
[void]$ui.CtxClients.Items.Add($miMark); [void]$ui.CtxClients.Items.Add((New-Object System.Windows.Controls.Separator))
foreach ($k in $ctxItems.Keys) {
    $mi = New-Object System.Windows.Controls.MenuItem; $mi.Header = $k
    $target = $ui[$ctxItems[$k]]
    $mi.Add_Click({ $target.RaiseEvent((New-Object System.Windows.RoutedEventArgs ([System.Windows.Controls.MenuItem]::ClickEvent))) }.GetNewClosure())
    [void]$ui.CtxClients.Items.Add($mi)
}
Update-BlockedList


# --- Wake-on-LAN, Ringe, Benachrichtigung ---
$ui.MnuWol.Add_Click({ try {
    $sel = @(Get-SelectedClients); if (-not $sel) { Add-Log 'Bitte Computer anhaken.'; return }
    Start-Background -Command 'Send-DUWakeOnLan' -Params @{ ComputerName = @($sel.Target); ConfigPath = $ui.TxtConfig.Text } -Label "Wecke $($sel.Count) Computer …"
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$rings = New-Object 'System.Collections.ObjectModel.ObservableCollection[DUGui34.RingRow]'
$ui.GridRings.ItemsSource = $rings
function Update-RingList {
    $rings.Clear()
    try {
        foreach ($r in @(Get-DURing -ConfigPath $ui.TxtConfig.Text)) {
            $x = New-Object DUGui34.RingRow
            $x.Name = $r.Name; $x.Enabled = if ($r.Enabled) { 'ja' } else { 'nein' }; $x.Target = $r.Target; $x.Schedule = $r.Schedule; $x.Window = $r.Window
            $x.Reboot = "$($r.RebootMode)$(if ($r.RebootAt) { " um $($r.RebootAt)" })"; $x.RequireRing = $r.RequireRing
            $x.LastRun = $r.LastRun; $x.LastResult = $r.LastResult; $x.Task = $r.Task; $x.NextRun = $r.NextRun
            $rings.Add($x)
        }
    } catch { Add-Log "FEHLER Ringe: $($_.Exception.Message)" }
}
$ui.Tabs.Add_SelectionChanged({ param($sender, $e) if ($e.OriginalSource -eq $ui.Tabs -and $ui.Tabs.SelectedItem -eq $ui.TabAuto) { Update-RingList } })
$ui.BtnRingRefresh.Add_Click({ Update-RingList })
$ui.BtnRingConfig.Add_Click({ Start-Process notepad.exe -ArgumentList "`"$($ui.TxtConfig.Text)`"" })
$ui.BtnRingRun.Add_Click({ try {
    $r = $ui.GridRings.SelectedItem; if (-not $r) { Add-Log 'Bitte einen Ring markieren.'; return }
    $a = [System.Windows.MessageBox]::Show("Ring '$($r.Name)' jetzt ausführen?`n`nJa = sofort, auch außerhalb des Wartungsfensters und ohne Prüfung des Vorgänger-Rings.`nNein = nur wenn Fenster und Vorgänger es erlauben.", 'Ring ausführen', 'YesNoCancel', 'Question')
    if ($a -eq 'Cancel') { return }
    $state.FillPending = $false
    Start-Background -Command 'Invoke-DURing' -Params @{ Name = $r.Name; ConfigPath = $ui.TxtConfig.Text; Force = ($a -eq 'Yes'); PassThru = $true } `
        -Label "Ring $($r.Name) läuft …" -OnDone { param($o) & $onUpdateDone $o; Update-RingList }
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.BtnRingSched.Add_Click({ try {
    $g = Show-Input "Unter welchem Konto sollen die Ringe laufen?`n`ngMSA-Konto eintragen (z. B. CONTOSO\gmsa-update`$), oder leer lassen und OK: dann wird nach Benutzer und Kennwort gefragt (Konto mit Adminrechten auf den Clients)." 'Zeitpläne einrichten' ''
    $p = @{ ConfigPath = $ui.TxtConfig.Text; Confirm = $false }
    if ($g) { $p.GmsaAccount = $g.Trim() }
    else {
        $cred = Get-Credential -Message 'Konto für die automatischen Update-Läufe (Adminrechte auf den Clients)'
        if (-not $cred) { return }
        $p.Credential = $cred
    }
    Start-Background -Command 'Register-DURingSchedule' -Params $p -Label 'Richte Zeitpläne ein …' -OnDone { Update-RingList }
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.BtnRingUnsched.Add_Click({ try {
    if ([System.Windows.MessageBox]::Show('Alle geplanten Ring-Tasks auf diesem Server entfernen?', 'Zeitpläne entfernen', 'YesNo', 'Question') -ne 'Yes') { return }
    Unregister-DURingSchedule -Confirm:$false; Update-RingList
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.BtnNotifyTest.Add_Click({ try {
    $cfgN = Get-Config
    if (-not $cfgN.Notify.TeamsWebhook -and -not ($cfgN.Notify.Mail -and $cfgN.Reporting.SmtpServer)) { Add-Log 'Keine Benachrichtigung eingerichtet: in der Konfiguration unter Notify die Teams-URL oder Mail = $true (plus Reporting.SmtpServer/MailTo) eintragen.'; return }
    $demo = @([pscustomobject]@{ ComputerName = $env:COMPUTERNAME; Status = 'Success'; Error = ''; RebootRequired = $false })
    Start-Background -Command 'Send-DUNotification' -Params @{ Summary = $demo; Title = 'DomainUpdate Testnachricht'; Config = $cfgN; Test = $true } -Label 'Sende Testnachricht …'
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })


# --- Compliance ---
$compl = New-Object 'System.Collections.ObjectModel.ObservableCollection[DUGui34.ComplianceRow]'
$ui.GridCompliance.ItemsSource = $compl
function Update-ComplianceList {
    $compl.Clear()
    try {
        foreach ($c in @(Get-DUCompliance -ConfigPath $ui.TxtConfig.Text | Sort-Object @{ e = { @{ 'Rot' = 0; 'Gelb' = 1; 'Grün' = 2 }[$_.Ampel] } }, Computer)) {
            $x = New-Object DUGui34.ComplianceRow
            $x.Computer = $c.Computer; $x.Light = $c.Ampel; $x.Days = [string]$c.DaysSinceUpToDate; $x.LastUpToDate = $c.LastUpToDate; $x.LastSeen = $c.LastSeen
            $x.LastStatus = ConvertTo-GuiStatus $c.LastStatus; $x.Pending = [string]$c.Pending; $x.PendingP1 = [string]$c.PendingP1
            $x.Reboot = if ($c.RebootRequired -eq 'True') { 'ja' } else { '' }; $x.OSBuild = $c.OSBuild
            $compl.Add($x)
        }
    } catch { Add-Log "FEHLER Compliance: $($_.Exception.Message)" }
    foreach ($k in @{ TxtCGreen = 'Grün'; TxtCYellow = 'Gelb'; TxtCRed = 'Rot' }.GetEnumerator()) { $ui[$k.Key].Text = "$($k.Value) $(@($compl | Where-Object Light -eq $k.Value).Count)" }
}
$ui.Tabs.Add_SelectionChanged({ param($sender, $e) if ($e.OriginalSource -eq $ui.Tabs -and $ui.Tabs.SelectedItem -eq $ui.TabCompliance) { Update-ComplianceList } })
$ui.BtnCRefresh.Add_Click({ Update-ComplianceList })
$ui.BtnCReport.Add_Click({ try { $f = Export-DUComplianceReport -ConfigPath $ui.TxtConfig.Text; Start-Process $f.FullName } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })

# --- Sicherheit ---
$ui.MnuGmsa.Add_Click({ try {
    $ou = $ui.CmbOU.Text
    $name = Show-Input "Name des Dienstkontos (gMSA):`n`nEs wird angelegt: Gruppe DU-UpdateAdmins, gMSA, Installation auf diesem Server, und eine GPO für die OU`n$ou`ndie DU-UpdateAdmins zu lokalen Administratoren macht." 'gMSA einrichten' 'gmsa-update'
    if (-not $name) { return }
    $p = @{ Name = $name.Trim(); Confirm = $false }
    if ($ou) { $p.TargetOU = @($ou) }
    Start-Background -Command 'New-DUServiceAccount' -Params $p -Label "Richte gMSA $name ein …"
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuSign.Add_Click({ try {
    if ([System.Windows.MessageBox]::Show("Alle Skripte des Tools mit dem Codesignatur-Zertifikat signieren?`n`nNach jeder Änderung an Skripten oder der Konfiguration erneut signieren.", 'Signieren', 'YesNo', 'Question') -ne 'Yes') { return }
    Start-Background -Command 'Set-DUScriptSignature' -Params @{ Confirm = $false } -Label 'Signiere Skripte …'
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuHttps.Add_Click({ try {
    $sel = @(Get-SelectedClients); if (-not $sel) { Add-Log 'Bitte Computer anhaken.'; return }
    Start-Background -Command 'Enable-DUWinRMHttps' -Params @{ ComputerName = @($sel.Target); AllowedIP = $ui.TxtMgmtIP.Text } `
        -Label "Richte WinRM HTTPS auf $($sel.Count) Computern ein …" -OnDone { Add-Log 'Wenn alle Clients HTTPS haben: in der Konfiguration Execution.UseSSL = $true setzen und die GUI neu starten.' }
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })


# --- Server-Cache ---
try { $ccfg = Get-Config; $ui.ChkCache.IsChecked = [bool]$ccfg.Cache.Enabled; if ($Local) { $ui.ChkCache.IsChecked = $false; $ui.ChkCache.IsEnabled = $false } } catch { }
$ui.MnuCacheInit.Add_Click({ try {
    $c = Get-Config
    $path = Show-Input 'Ordner für den Cache auf DIESEM Server (genug Platz, je Monat einige GB):' 'Server-Cache einrichten' $c.Cache.Path
    if (-not $path) { return }
    $r = Initialize-DUCache -Path $path -ShareName (Split-Path $c.Cache.Share -Leaf) -Confirm:$false
    Add-Log "Server-Cache: Ordner $($r.Path), Freigabe $($r.Share). Falls der Pfad vom Standard abweicht: Cache.Path in der Konfiguration anpassen."
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuCacheStatus.Add_Click({ try {
    $st = Get-DUCacheStatus -ConfigPath $ui.TxtConfig.Text
    Add-Log "Server-Cache: $($st.Path) / $($st.Share) - aktiv: $($st.Enabled), $($st.Files) Dateien, $($st.SizeGB) GB (Windows Update: $($st.WindowsUpdateFiles) Dateien, winget: $($st.WingetPackages) Pakete)"
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuCacheOpen.Add_Click({ try { $p = (Get-Config).Cache.Path; if (Test-Path $p) { Start-Process explorer.exe -ArgumentList "`"$p`"" } else { Add-Log "Cache-Ordner $p gibt es noch nicht (wird beim ersten Scan angelegt)." } } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })

# Gruppierung Tab 2 + Status-Tab
$ui.CmbGroup.Add_SelectionChanged({ $window.Dispatcher.BeginInvoke([action] {
    $pendingView.GroupDescriptions.Clear()
    switch ($ui.CmbGroup.SelectedIndex) {
        1 { $pendingView.GroupDescriptions.Add((New-Object System.Windows.Data.PropertyGroupDescription 'Computer')) }
        2 { $pendingView.GroupDescriptions.Add((New-Object System.Windows.Data.PropertyGroupDescription 'Name')) }
        3 { $pendingView.GroupDescriptions.Add((New-Object System.Windows.Data.PropertyGroupDescription 'Priority')) }
    }
}) | Out-Null })
$ui.CmbStatusView.Add_SelectionChanged({ $window.Dispatcher.BeginInvoke([action] { Update-StatusView }) | Out-Null })
$ui.TxtSFilter.Add_TextChanged({ Update-StatusView })
$ui.ChkSOpen.Add_Click({ Update-StatusView })
$ui.BtnSRefresh.Add_Click({ Update-StatusView })
$ui.Tabs.Add_SelectionChanged({ param($sender, $e) if ($e.OriginalSource -eq $ui.Tabs -and $ui.Tabs.SelectedItem -eq $ui.TabStatus) { Update-StatusView } })

# =============================================================================
# v3.4: Nebenläufige Hilfsaufträge (Detailfenster, Suche ...), ohne den Hauptlauf zu blockieren
# =============================================================================
$script:detached = New-Object System.Collections.ArrayList
function Update-DetachedBusy {
    # Hintergrundaufträge (Reparatur, Deinstallation …): drehendes Symbol, Laufbalken und Laufzeit, ohne Knöpfe zu sperren
    if ($state.PS) { return }
    $jobs = @($script:detached)
    try {
        $rt = $ui.RunSpinner.RenderTransform
        if ($jobs.Count) {
            $j = $jobs[0]; $el = (Get-Date) - $j.Start
            $ui.TxtStatus.Text = '{0}  -  läuft {1:00}:{2:00}{3}' -f $j.Label, [math]::Floor($el.TotalMinutes), $el.Seconds, $(if ($jobs.Count -gt 1) { " (+$($jobs.Count - 1) weitere)" })
            if (-not $ui.Progress.IsIndeterminate) { $ui.Progress.IsIndeterminate = $true }
            if ($ui.RunSpinner.Visibility -ne 'Visible') {
                $ui.RunSpinner.Visibility = 'Visible'
                $an = New-Object System.Windows.Media.Animation.DoubleAnimation(0, 360, (New-Object System.Windows.Duration([TimeSpan]::FromSeconds(1.2))))
                $an.RepeatBehavior = [System.Windows.Media.Animation.RepeatBehavior]::Forever
                $rt.BeginAnimation([System.Windows.Media.RotateTransform]::AngleProperty, $an)
            }
        } elseif ($ui.RunSpinner.Visibility -eq 'Visible') {
            $rt.BeginAnimation([System.Windows.Media.RotateTransform]::AngleProperty, $null); $ui.RunSpinner.Visibility = 'Collapsed'
            $ui.Progress.IsIndeterminate = $false; $ui.Progress.Maximum = 1; $ui.Progress.Value = 1; $ui.TxtStatus.Text = 'Fertig.'
        }
    } catch { }
}
function Start-Detached {
    param([string]$Command, [hashtable]$Params, [scriptblock]$OnDone, [string]$Label)
    $rs = [runspacefactory]::CreateRunspace(); $rs.Open()
    $ps = [powershell]::Create(); $ps.Runspace = $rs
    [void]$ps.AddScript({ param($ModulePath, $Cmd, $P) Import-Module $ModulePath -Force; & $Cmd @P }).AddArgument($modulePath).AddArgument($Command).AddArgument($Params)
    if ($Label) { Add-Log "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') [GUI  ] $Label" }
    [void]$script:detached.Add(@{ PS = $ps; Handle = $ps.BeginInvoke(); OnDone = $OnDone; Index = 0; Label = $(if ($Label) { $Label.TrimEnd(' ', '…') } else { $Command }); Start = Get-Date })
    Update-DetachedBusy
}
$dtimer = New-Object System.Windows.Threading.DispatcherTimer
$dtimer.Interval = [TimeSpan]::FromMilliseconds(700)
$dtimer.Add_Tick({
    foreach ($j in @($script:detached)) {
        try {
            $info = $j.PS.Streams.Information
            while ($j.Index -lt $info.Count) { Add-Log ([string]$info[$j.Index].MessageData); $j.Index++ }
            if (-not $j.Handle.IsCompleted) { continue }
            $out = @(); try { $out = @($j.PS.EndInvoke($j.Handle)) } catch { $ex = $_.Exception; while ($ex.InnerException) { $ex = $ex.InnerException }; if ($ex -is [System.Management.Automation.RuntimeException] -and $ex.ErrorRecord) { $ex = $ex.ErrorRecord.Exception }; Add-Log "FEHLER: $($ex.Message)"; $j.Error = $ex.Message }
            while ($j.Index -lt $info.Count) { Add-Log ([string]$info[$j.Index].MessageData); $j.Index++ }
            foreach ($e in $j.PS.Streams.Error) { Add-Log "FEHLER: $($e.Exception.Message)" }
            $j.PS.Runspace.Close(); $j.PS.Dispose()
            $script:detached.Remove($j)
            if ($j.OnDone) { Add-DeferredDone $j.OnDone $out $j.Error }
        } catch { $script:detached.Remove($j); Add-Log "GUI-FEHLER: $($_.Exception.Message)" }
    }
    Update-DetachedBusy
})
$dtimer.Start()
foreach ($m in @($script:migSteps)) { if ($m) { Add-Log "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') [MIGR ] $m" } }

# --- v4.2: Zeilenumbruch in allen Tabellen, Links anklickbar
$script:GridLinkRx = 'https?://[^\s"<>]+'
function Get-CellUrl([string]$Text) { $u = [regex]::Match($Text, $script:GridLinkRx); if ($u.Success) { $u.Value.TrimEnd([char[]]'.,;)') } else { '' } }
function Update-GridCellLink($tb) {
    if ($tb -isnot [System.Windows.Controls.TextBlock]) { return }
    $u = Get-CellUrl $tb.Text
    if ($u) { $tb.Foreground = '#0B5CAD'; $tb.TextDecorations = [System.Windows.TextDecorations]::Underline; $tb.Cursor = 'Hand'; $tb.ToolTip = "Link öffnen: $u"
        # reine Links einzeilig mit … (sonst bricht eine schmale Spalte die URL Zeichen für Zeichen um und die Zeile wird riesig)
        if (([string]$tb.Text).Trim() -eq $u) { $tb.TextWrapping = 'NoWrap'; $tb.TextTrimming = 'CharacterEllipsis' } }
    else { foreach ($dp in [System.Windows.Controls.TextBlock]::ForegroundProperty, [System.Windows.Controls.TextBlock]::TextDecorationsProperty, [System.Windows.FrameworkElement]::CursorProperty, [System.Windows.FrameworkElement]::ToolTipProperty, [System.Windows.Controls.TextBlock]::TextWrappingProperty, [System.Windows.Controls.TextBlock]::TextTrimmingProperty) { $tb.ClearValue($dp) } }
}
$script:GridCellUpdated = [System.EventHandler[System.Windows.Data.DataTransferEventArgs]] { param($s, $e) Update-GridCellLink $s }
$script:GridCellLoaded = [System.Windows.RoutedEventHandler] { param($s, $e) Update-GridCellLink $s }
$script:GridCellClick = [System.Windows.Input.MouseButtonEventHandler] { param($s, $e)
    $u = Get-CellUrl $s.Text
    if ($u -and $e.ClickCount -eq 1) { try { Start-Process $u } catch { Add-Log "Link: $($_.Exception.Message)" } } }
function Enable-GridWrap($Grid, [int]$MaxCol = 520) {
    # Text in Tabellenzellen umbrechen statt abschneiden (Zeilenhöhe wächst mit), URLs als Link (Klick öffnet). Mehrfachaufruf unschädlich.
    if ($Grid -isnot [System.Windows.Controls.DataGrid]) { return }
    $text = @($Grid.Columns | Where-Object { $_ -is [System.Windows.Controls.DataGridTextColumn] })
    if (-not $text) { return }
    if (-not @($Grid.Columns | Where-Object { $_.Width.IsStar })) { $text[-1].Width = New-Object System.Windows.Controls.DataGridLength(1, 'Star') }
    foreach ($col in $text) { try {
        if ($col.ElementStyle -and $col.ElementStyle.Resources.Contains('DUWrap')) { continue }
        $st = New-Object System.Windows.Style([System.Windows.Controls.TextBlock], $col.ElementStyle)
        $st.Resources.Add('DUWrap', $true)
        # nur an Leerzeichen umbrechen (WrapWithOverflow), nie mitten im Wort
        $st.Setters.Add((New-Object System.Windows.Setter([System.Windows.Controls.TextBlock]::TextWrappingProperty, [System.Windows.TextWrapping]::WrapWithOverflow)))
        $st.Setters.Add((New-Object System.Windows.EventSetter([System.Windows.FrameworkElement]::LoadedEvent, $script:GridCellLoaded)))
        $st.Setters.Add((New-Object System.Windows.EventSetter([System.Windows.Data.Binding]::TargetUpdatedEvent, $script:GridCellUpdated)))
        $st.Setters.Add((New-Object System.Windows.EventSetter([System.Windows.UIElement]::MouseLeftButtonUpEvent, $script:GridCellClick)))
        $col.ElementStyle = $st
        try { if ($col.Binding) { $col.Binding.NotifyOnTargetUpdated = $true } } catch { }
        if (-not $col.Width.IsStar -and $col.MaxWidth -gt $MaxCol) { $col.MaxWidth = $MaxCol }
        if ($col.Width.IsStar) { if ($col.MinWidth -lt 160) { $col.MinWidth = 160 } } elseif ($col.MinWidth -lt 50) { $col.MinWidth = 50 }
    } catch { } }
}
function New-DUWindow([string]$Xaml) {
    $w = [Windows.Markup.XamlReader]::Parse($Xaml)
    $w.Owner = $window
    $names = @{}
    foreach ($m in [regex]::Matches($Xaml, 'Name="(\w+)"')) { $o = $w.FindName($m.Groups[1].Value); if ($o) { $names[$m.Groups[1].Value] = $o } }
    foreach ($o in @($names.Values)) { if ($o -is [System.Windows.Controls.DataGrid]) { Enable-GridWrap $o; $o.Add_Loaded({ Enable-GridWrap $this }) } }
    $names.Window = $w
    $names
}
function Test-Targets([object[]]$Sel) {
    if (-not $Sel) { [System.Windows.MessageBox]::Show('Bitte mindestens einen Computer anhaken.', 'WinDomain Toolkit') | Out-Null; return $false }
    $true
}

# =============================================================================
# Neustart / Herunterfahren sofort
# =============================================================================
function Start-PowerNow([string]$Mode, [string[]]$Targets) {
    if (-not $Targets) { return }
    $what = if ($Mode -eq 'Shutdown') { 'herunterfahren' } else { 'neu starten' }
    $srv = @($clients | Where-Object { $Targets -contains $_.Target -and ($_.Role -in 'Server', 'DC' -or $_.OS -like '*Server*') } | ForEach-Object Name)
    $in = Show-Input "$($Targets.Count) Computer $what`:`n$((@($Targets | ForEach-Object { ($_ -split '\.')[0] }) | Select-Object -First 12) -join ', ')$(if ($srv) { "`n`nACHTUNG Server: $($srv -join ', ')" })`n`nVorwarnung in Minuten (0 = sofort).`nLäuft auf einem Rechner noch eine Installation, wartet er, bis sie durch ist, und startet dann`nmit Vorwarnung (Spalte Neustart zeigt 'WARTET', abbrechen: Neustart / Herunterfahren > Geplante oder wartende Neustarts abbrechen). Mit ! dahinter (z. B. 5!) sofort ohne Prüfung." "Jetzt $what" '5'
    if (-not $in) { return }
    $force = $in.Trim().EndsWith('!')
    $n = 0; if (-not [int]::TryParse(($in.Trim().TrimEnd('!')), [ref]$n) -or $n -lt 0) { throw "Ungültige Minutenangabe '$in'." }
    $q = "Bitte alle Einstellungen prüfen:`n`nAktion: $(if ($Mode -eq 'Shutdown') { 'HERUNTERFAHREN' } else { 'NEU STARTEN' })`nComputer ($($Targets.Count)): $((@($Targets | ForEach-Object { ($_ -split '\.')[0] }) | Select-Object -First 15) -join ', ')$(if ($Targets.Count -gt 15) { ' …' })" +
         "`nServer dabei: $(if ($srv) { 'JA - ' + ($srv -join ', ') } else { 'nein' })`nVorwarnung: $(if ($n -eq 0) { 'keine, SOFORT' } else { "$n Min." })" +
         "`nLaufende Installation: $(if ($force) { 'TROTZDEM ausführen (!)' } else { 'erst Ende abwarten' })`n`nJetzt ausführen?"
    if ([System.Windows.MessageBox]::Show($q, "Jetzt $what", 'YesNo', 'Warning', 'No') -ne 'Yes') { Add-Log "Abgebrochen: Computer $what"; return }
    $cmd = if ($Mode -eq 'Shutdown') { 'Stop-DUComputer' } else { 'Restart-DUComputer' }
    $p = @{ ComputerName = $Targets; WarnMinutes = $n; Confirm = $false }
    if ($force) { $p.Force = $true }
    if ($state.PS) { Start-Detached -Command $cmd -Params $p -Label "Computer $what ($($Targets.Count)) …" }
    else { Start-Background -Command $cmd -Params $p -Label "Computer $what ($($Targets.Count)) in $n Min. …" }
}
$ui.MnuRestartNow.Add_Click({ try { $sel = @(Get-SelectedClients); if (Test-Targets $sel) { Start-PowerNow 'Restart' @($sel.Target) } } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuShutdownNow.Add_Click({ try { $sel = @(Get-SelectedClients); if (Test-Targets $sel) { Start-PowerNow 'Shutdown' @($sel.Target) } } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })

# =============================================================================
# Detailansicht eines Systems
# =============================================================================
$detailXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Systemdetails" Height="760" Width="1100" WindowStartupLocation="CenterOwner" FontFamily="Segoe UI" FontSize="13" Background="#F3F5F8">
  <DockPanel Margin="8">
    <StackPanel DockPanel.Dock="Top">
      <TextBlock Name="DTitle" FontSize="20" FontWeight="SemiBold" Foreground="#1F4E79"/>
      <TextBlock Name="DSub" Foreground="#555" Margin="0,2,0,6" TextWrapping="Wrap"/>
      <WrapPanel Margin="0,0,0,6">
        <Button Name="DRefresh" Content="Aktualisieren (live)" Padding="10,3" Margin="0,0,6,0" Background="#2B579A" Foreground="White" FontWeight="SemiBold"/>
        <Button Name="DRemote" Content="Fernzugriff ▾" Padding="10,3" Margin="0,0,6,0"/>
        <Button Name="DRestart" Content="Neu starten …" Padding="10,3" Margin="0,0,6,0"/>
        <Button Name="DShutdown" Content="Herunterfahren …" Padding="10,3" Margin="0,0,6,0"/>
        <Button Name="DWake" Content="Aufwecken (WoL)" Padding="10,3" Margin="0,0,6,0"/>
        <Button Name="DRbPlan" Content="Geplante Neustarts" Padding="10,3" Margin="0,0,6,0"/>
        <Button Name="DReport" Content="HTML-Bericht" Padding="10,3" Margin="0,0,6,0"/>
        <Button Name="DExport" Content="Exportieren …" Padding="10,3" Margin="0,0,6,0"/>
        <Button Name="DHistory" Content="Update-Verlauf" Padding="10,3" Margin="0,0,6,0"/>
        <TextBlock Name="DState" VerticalAlignment="Center" Margin="10,0,0,0" Foreground="#2B579A"/>
      </WrapPanel>
    </StackPanel>
    <TabControl>
      <TabItem Header=" Übersicht ">
        <DataGrid Name="DOverview" AutoGenerateColumns="False" IsReadOnly="True" HeadersVisibility="None" GridLinesVisibility="Horizontal" Background="White" RowHeaderWidth="0">
          <DataGrid.Columns>
            <DataGridTextColumn Binding="{Binding Feld}" Width="200" FontWeight="SemiBold"/>
            <DataGridTextColumn Binding="{Binding Wert}" Width="*"><DataGridTextColumn.ElementStyle><Style TargetType="TextBlock"><Setter Property="TextWrapping" Value="Wrap"/></Style></DataGridTextColumn.ElementStyle></DataGridTextColumn>
          </DataGrid.Columns>
        </DataGrid>
      </TabItem>
      <TabItem Header=" Laufwerke ">
        <DockPanel>
          <TextBlock DockPanel.Dock="Bottom" Text="Festplatten / SSDs" FontWeight="SemiBold" Margin="0,8,0,2"/>
          <DataGrid Name="DDisks" DockPanel.Dock="Bottom" Height="190" AutoGenerateColumns="False" IsReadOnly="True" Background="White" RowHeaderWidth="0">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Modell" Binding="{Binding Model}" Width="*"/>
              <DataGridTextColumn Header="Typ" Binding="{Binding Type}" Width="70"/>
              <DataGridTextColumn Header="Bus" Binding="{Binding Bus}" Width="70"/>
              <DataGridTextColumn Header="GB" Binding="{Binding SizeGB}" Width="60"/>
              <DataGridTextColumn Header="Zustand" Binding="{Binding Health}" Width="80"/>
              <DataGridTextColumn Header="Abnutzung %" Binding="{Binding WearPct}" Width="90"/>
              <DataGridTextColumn Header="Temp °C" Binding="{Binding TempC}" Width="65"/>
              <DataGridTextColumn Header="Betriebsstd." Binding="{Binding PowerOnHours}" Width="85"/>
              <DataGridTextColumn Header="Seriennummer" Binding="{Binding Serial}" Width="150"/>
            </DataGrid.Columns>
          </DataGrid>
          <DataGrid Name="DVolumes" AutoGenerateColumns="False" IsReadOnly="True" Background="White" RowHeaderWidth="0">
            <DataGrid.Columns>
              <DataGridTextColumn Header="LW" Binding="{Binding Drive}" Width="45"/>
              <DataGridTextColumn Header="Name" Binding="{Binding Label}" Width="140"/>
              <DataGridTextColumn Header="Dateisystem" Binding="{Binding FileSystem}" Width="85"/>
              <DataGridTextColumn Header="Größe GB" Binding="{Binding SizeGB}" Width="80"/>
              <DataGridTextColumn Header="Frei GB" Binding="{Binding FreeGB}" Width="75"/>
              <DataGridTemplateColumn Header="Belegt" Width="230" SortMemberPath="UsedPct">
                <DataGridTemplateColumn.CellTemplate><DataTemplate>
                  <Grid><ProgressBar Name="PB" Value="{Binding UsedPct, Mode=OneWay}" Maximum="100" Height="16" Foreground="#43A047"/>
                  <TextBlock Text="{Binding UsedPct, StringFormat={}{0} %}" HorizontalAlignment="Center" FontSize="11"/></Grid>
                  <DataTemplate.Triggers>
                    <DataTrigger Binding="{Binding Warn}" Value="1"><Setter TargetName="PB" Property="Foreground" Value="#F9A825"/></DataTrigger>
                    <DataTrigger Binding="{Binding Warn}" Value="2"><Setter TargetName="PB" Property="Foreground" Value="#E53935"/></DataTrigger>
                  </DataTemplate.Triggers>
                </DataTemplate></DataGridTemplateColumn.CellTemplate>
              </DataGridTemplateColumn>
              <DataGridTextColumn Header="Wechseldatenträger" Binding="{Binding Removable}" Width="120"/>
              <DataGridTextColumn Header="BitLocker" Binding="{Binding BitLocker}" Width="*"/>
            </DataGrid.Columns>
          </DataGrid>
        </DockPanel>
      </TabItem>
      <TabItem Header=" Hardware ">
        <DockPanel>
          <TextBlock DockPanel.Dock="Top" Text="Prozessor" FontWeight="SemiBold" Margin="0,4,0,2"/>
          <DataGrid Name="DCpu" DockPanel.Dock="Top" Height="80" AutoGenerateColumns="False" IsReadOnly="True" Background="White" RowHeaderWidth="0">
            <DataGrid.Columns>
              <DataGridTextColumn Header="CPU" Binding="{Binding Name}" Width="*"/>
              <DataGridTextColumn Header="Kerne" Binding="{Binding Cores}" Width="60"/>
              <DataGridTextColumn Header="Threads" Binding="{Binding Threads}" Width="65"/>
              <DataGridTextColumn Header="MHz" Binding="{Binding MaxMHz}" Width="65"/>
              <DataGridTextColumn Header="Last %" Binding="{Binding LoadPct}" Width="60"/>
            </DataGrid.Columns>
          </DataGrid>
          <TextBlock Name="DRamHead" DockPanel.Dock="Top" Text="Arbeitsspeicher" FontWeight="SemiBold" Margin="0,8,0,2"/>
          <DataGrid Name="DRam" AutoGenerateColumns="False" IsReadOnly="True" Background="White" RowHeaderWidth="0">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Steckplatz" Binding="{Binding Slot}" Width="140"/>
              <DataGridTextColumn Header="GB" Binding="{Binding GB}" Width="50"/>
              <DataGridTextColumn Header="MHz" Binding="{Binding MHz}" Width="60"/>
              <DataGridTextColumn Header="Hersteller" Binding="{Binding Manufacturer}" Width="150"/>
              <DataGridTextColumn Header="Teilenummer" Binding="{Binding PartNumber}" Width="*"/>
            </DataGrid.Columns>
          </DataGrid>
        </DockPanel>
      </TabItem>
      <TabItem Header=" USB &amp; Geräte ">
        <DataGrid Name="DUsb" AutoGenerateColumns="False" IsReadOnly="True" Background="White" RowHeaderWidth="0">
          <DataGrid.Columns>
            <DataGridTextColumn Header="Klasse" Binding="{Binding Class}" Width="130"/>
            <DataGridTextColumn Header="Gerät" Binding="{Binding Name}" Width="*"/>
            <DataGridTextColumn Header="Hersteller" Binding="{Binding Manufacturer}" Width="180"/>
            <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="70"/>
            <DataGridTextColumn Header="Instanz" Binding="{Binding InstanceId}" Width="260"/>
          </DataGrid.Columns>
        </DataGrid>
      </TabItem>
      <TabItem Header=" Netzwerk ">
        <DataGrid Name="DNet" AutoGenerateColumns="False" IsReadOnly="True" Background="White" RowHeaderWidth="0">
          <DataGrid.Columns>
            <DataGridTextColumn Header="Adapter" Binding="{Binding Name}" Width="*"/>
            <DataGridTextColumn Header="MAC" Binding="{Binding Mac}" Width="140"/>
            <DataGridTextColumn Header="IP" Binding="{Binding IP}" Width="150"/>
            <DataGridTextColumn Header="/" Binding="{Binding Prefix}" Width="35"/>
            <DataGridTextColumn Header="Gateway" Binding="{Binding Gateway}" Width="120"/>
            <DataGridTextColumn Header="DNS" Binding="{Binding Dns}" Width="160"/>
            <DataGridTextColumn Header="DHCP" Binding="{Binding Dhcp}" Width="55"/>
          </DataGrid.Columns>
        </DataGrid>
      </TabItem>
      <TabItem Name="DSecTab" Header=" Sicherheit &amp; Lizenzen ">
        <DockPanel>
          <DockPanel DockPanel.Dock="Top" Margin="0,4,0,4">
            <Button Name="DWarranty" DockPanel.Dock="Right" Content="Garantie beim Hersteller prüfen" Padding="10,3" Margin="6,0,0,0"/>
            <Border Name="DSecLight" CornerRadius="3" Padding="10,4" Background="#EEEEEE"><TextBlock Name="DSecText" TextWrapping="Wrap" FontWeight="SemiBold"/></Border>
          </DockPanel>
          <DataGrid Name="DSec" AutoGenerateColumns="False" IsReadOnly="True" HeadersVisibility="None" GridLinesVisibility="Horizontal" Background="White" RowHeaderWidth="0">
          <DataGrid.Columns>
            <DataGridTextColumn Binding="{Binding Feld}" Width="200" FontWeight="SemiBold"/>
            <DataGridTextColumn Binding="{Binding Wert}" Width="*"><DataGridTextColumn.ElementStyle><Style TargetType="TextBlock"><Setter Property="TextWrapping" Value="Wrap"/></Style></DataGridTextColumn.ElementStyle></DataGridTextColumn>
          </DataGrid.Columns>
          </DataGrid>
        </DockPanel>
      </TabItem>
      <TabItem Name="DEvTab" Header=" Ereignisse ">
        <DockPanel>
          <TextBlock Name="DEvSum" DockPanel.Dock="Top" TextWrapping="Wrap" Margin="0,4,0,6" FontWeight="SemiBold"/>
          <TextBlock DockPanel.Dock="Top" Foreground="#555" Margin="0,0,0,6" Text="Doppelklick auf eine Zeile: vollständiger Meldungstext zum Lesen und Kopieren. Dort auch der Link zur Suche nach dieser Ereignis-ID auf Microsoft Learn."/>
          <DataGrid Name="DEvents" AutoGenerateColumns="False" IsReadOnly="True" Background="White" RowHeaderWidth="0">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Protokoll" Binding="{Binding Log}" Width="80"/>
              <DataGridTextColumn Header="Quelle" Binding="{Binding Source}" Width="160"/>
              <DataGridTextColumn Header="ID" Binding="{Binding Id}" Width="55"/>
              <DataGridTextColumn Header="Anzahl" Binding="{Binding Count}" Width="55"/>
              <DataGridTextColumn Header="Zuletzt" Binding="{Binding Last}" Width="130"/>
              <DataGridTextColumn Header="Meldung" Binding="{Binding Message}" Width="*"/>
            </DataGrid.Columns>
          </DataGrid>
        </DockPanel>
      </TabItem>
      <TabItem Name="DSwTab" Header=" Software ">
        <DockPanel>
          <DockPanel DockPanel.Dock="Top" Margin="0,4,0,4">
            <Button Name="DSwUninstall" DockPanel.Dock="Right" Content="Markierte deinstallieren …" Padding="10,3" Margin="6,0,0,0"/>
            <Button Name="DSwInstall" DockPanel.Dock="Right" Content="Software installieren …" Padding="10,3" Margin="6,0,0,0"/>
            <TextBlock Text="Filter:" VerticalAlignment="Center" Margin="0,0,6,0"/>
            <TextBox Name="DSwFilter" Padding="3"/>
          </DockPanel>
          <DataGrid Name="DSoftware" AutoGenerateColumns="False" IsReadOnly="True" Background="White" RowHeaderWidth="0" SelectionMode="Extended">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Name" Binding="{Binding Name}" Width="*"/>
              <DataGridTextColumn Header="Version" Binding="{Binding Version}" Width="120"/>
              <DataGridTextColumn Header="Hersteller" Binding="{Binding Publisher}" Width="200"/>
              <DataGridTextColumn Header="Installiert" Binding="{Binding InstallDate}" Width="85"/>
              <DataGridTextColumn Header="Bereich" Binding="{Binding Scope}" Width="70"/>
              <DataGridTextColumn Header="MB" Binding="{Binding SizeMB}" Width="60"/>
            </DataGrid.Columns>
          </DataGrid>
        </DockPanel>
      </TabItem>
    </TabControl>
  </DockPanel>
</Window>
'@

function Format-DUBool($v) { if ($v -eq $true -or $v -eq 'True') { 'ja' } elseif ($v -eq $false -or $v -eq 'False') { 'nein' } else { [string]$v } }
function Format-DUDate($v) { if ($v -is [datetime]) { $v.ToString('dd.MM.yyyy HH:mm') } elseif ($v) { ([string]$v -replace 'T', ' ') -replace '(\d\d:\d\d):\d\d$', '$1' } else { '' } }
function Update-DetailView($o) {
    $d = $script:detail
    if (-not $o) { return }
    $d.Data = $o
    $tx = & (Get-Module DomainUpdate) { param($a) Get-DUSecurityText $a } $o
    $d.DTitle.Text = "$($o.ComputerName)  -  $($o.Manufacturer) $($o.Model)"
    $d.DSub.Text = "$($o.OS) $($o.OSVersion) (Build $($o.OSBuild))   |   Stand: $(Format-DUDate $o.Collected) ($($o.Source))"
    $cpu = @($o.Cpu | ForEach-Object { "$($_.Name) - $($_.Cores) Kerne / $($_.Threads) Threads" }) -join '; '
    $vol = @($o.Volumes | Where-Object { -not $_.Removable -or $_.Removable -eq 'False' } | ForEach-Object { "$($_.Drive) $($_.UsedPct) % belegt ($($_.FreeGB) GB frei von $($_.SizeGB) GB)" }) -join '; '
    $kv = [ordered]@{
        'Letzter Start'          = "$(Format-DUDate $o.LastBoot)   (läuft seit $($o.UptimeHours) h)"
        'Neustart ausstehend'    = $(if ($o.RebootPending) { "ja ($($o.RebootPending))" } else { 'nein' })
        'Letztes Update'         = $o.LastUpdate
        'Letzter Hotfix'         = $o.LastHotfix
        'Letzter DomainUpdate-Lauf' = Format-DUDate $o.LastDomainUpdate
        'Angemeldet'             = $(if (@($o.Users).Count) { @($o.Users) -join ', ' } else { $o.LoggedOnUser })
        'Hersteller / Modell'    = "$($o.Manufacturer) $($o.Model) $(if ($o.SystemFamily) { "($($o.SystemFamily))" })"
        'Seriennummer'           = $o.SerialNumber
        'Mainboard'              = $o.BaseBoard
        'BIOS'                   = "$($o.BiosVendor) $($o.BiosVersion) vom $($o.BiosDate)"
        'Firmware / Secure Boot' = "$($o.BiosMode), Secure Boot: $(Format-DUBool $o.SecureBoot)"
        'TPM'                    = $o.Tpm
        'Betriebssystem'         = "$($o.OS) $($o.OSVersion), Build $($o.OSBuild), $($o.OSArch)"
        'OS installiert am'      = $o.OSInstallDate
        'CPU'                    = $cpu
        'RAM'                    = "$($o.RamGB) GB (frei $($o.RamFreeGB) GB), $(@($o.RamModules).Count) von $($o.RamSlots) Steckplätzen belegt"
        'Laufwerke'              = $vol
        'Grafik'                 = @($o.Gpu) -join '; '
        'Monitore'               = @($o.Monitors) -join '; '
        'Drucker'                = @($o.Printers) -join '; '
        'Akku'                   = @($o.Battery) -join '; '
        'Defender'               = $o.Defender
        'Virenschutz'            = $tx.Virenschutz
        'Domäne / Zeitzone'      = "$($o.Domain) / $($o.TimeZone)"
        'MAC-Adressen'           = @($o.Nics | ForEach-Object { "$($_.Mac) ($($_.IP))" }) -join ', '
        'Software'               = "$(@($o.Software).Count) Programme (Reiter Software)"
    }
    $d.DOverview.ItemsSource = @($kv.Keys | ForEach-Object { [pscustomobject]@{ Feld = $_; Wert = [string]$kv[$_] } })
    $d.DVolumes.ItemsSource = @($o.Volumes | ForEach-Object {
        [pscustomobject]@{ Drive = $_.Drive; Label = $_.Label; FileSystem = $_.FileSystem; SizeGB = $_.SizeGB; FreeGB = $_.FreeGB; UsedPct = [double]$_.UsedPct
                           Warn = $(if ([double]$_.UsedPct -ge 90) { '2' } elseif ([double]$_.UsedPct -ge 75) { '1' } else { '0' }); Removable = Format-DUBool $_.Removable; BitLocker = $_.BitLocker } })
    $d.DDisks.ItemsSource = @($o.Disks)
    $d.DCpu.ItemsSource = @($o.Cpu)
    $d.DRamHead.Text = "Arbeitsspeicher: $($o.RamGB) GB, $(@($o.RamModules).Count) von $($o.RamSlots) Steckplätzen"
    $d.DRam.ItemsSource = @($o.RamModules)
    $d.DUsb.ItemsSource = @($o.Usb)
    $d.DNet.ItemsSource = @($o.Network)
    # Sicherheit & Lizenzen
    $sx = $o.Security; $ev = $o.Events
    $rt = try { & (Get-Module DomainUpdate) { param($a) Get-DUSecurityRating $a $null } $o } catch { $null }
    if ($rt) {
        $d.DSecText.Text = "Sicherheitsampel: $($rt.Light)$(if ($rt.Reasons) { "  -  $($rt.Reasons)" })"
        $d.DSecLight.Background = [System.Windows.Media.BrushConverter]::new().ConvertFromString($(switch ($rt.Light) { 'Rot' { '#EF9A9A' } 'Gelb' { '#FFE082' } default { '#C8E6C9' } }))
        $d.DSecTab.Header = " Sicherheit ($($rt.Light)) & Lizenzen "
    }
    $d.WarrantyUrl = try { Get-DUWarrantyUrl -Manufacturer $o.Manufacturer -Serial $o.SerialNumber } catch { '' }
    $d.DWarranty.IsEnabled = [bool]$d.WarrantyUrl
    $sk = [ordered]@{}
    if ($sx) {
        $sk['BitLocker (Systemlaufwerk)'] = $sx.BitLocker
        $sk['Echtzeitschutz (Defender)'] = $tx.Echtzeitschutz
        $sk['Virenschutz-Produkte'] = $tx.Virenschutz
        $sk['Firewall'] = $sx.Firewall
        $sk['Secure Boot / TPM'] = "$(Format-DUBool $sx.SecureBoot) / $($sx.Tpm)"
        $sk['Lokale Administratoren'] = "$($sx.LocalAdmins) ($($sx.LocalAdminCount))"
        $sk['Kennwort läuft nie ab'] = $tx.KennwortNieAb
        $sk['Gastkonto aktiv'] = $tx.Gastkonto
        $sk['SMBv1'] = $tx.Smb1
        $sk['Remotedesktop'] = Format-DUBool $sx.RdpEnabled
        $sk['UAC'] = Format-DUBool $sx.UacEnabled
        $sk['LAPS'] = Format-DUBool $sx.LapsInstalled
    }
    else { $sk['Sicherheit'] = 'keine Daten - bitte "Aktualisieren" (ab v3.6 erfasst)' }
    $sk['Windows-Aktivierung'] = $o.WindowsActivation
    $sk['OEM-Key im BIOS'] = Format-DUBool $o.OemKeyInBios
    $sk['Office'] = $tx.Office
    $sk['Lizenzen'] = @($o.Licenses | ForEach-Object { "$($_.Product) [$($_.Channel)] $($_.Status)$(if ($_.KeyEnd) { " ...$($_.KeyEnd)" })" }) -join '; '
    $sk['Seriennummer / Garantie'] = "$($o.SerialNumber)  $(if ($d.WarrantyUrl) { $d.WarrantyUrl } else { '(kein Garantie-Link für diesen Hersteller)' })"
    $sk['BIOS vom / OS installiert'] = "$($o.BiosDate) / $($o.OSInstallDate)"
    $d.DSec.ItemsSource = @($sk.Keys | ForEach-Object { [pscustomobject]@{ Feld = $_; Wert = [string]$sk[$_] } })
    if ($ev) {
        $d.DEvSum.Text = "Letzte $($ev.Days) Tage: $($ev.SystemErrors) Systemfehler, $($ev.AppErrors) Anwendungsfehler, $($ev.Bluescreens) Bluescreens$(if ($ev.LastBluescreen) { " (zuletzt $($ev.LastBluescreen))" }), $($ev.UnexpectedShutdowns) unerwartete Abschaltungen, $($ev.KernelPower41) Stromausfälle (41), $($ev.FailedLogons) fehlgeschlagene Anmeldungen$(if ($ev.FailedLogonTop) { ": $($ev.FailedLogonTop)" })"
        $d.DEvents.ItemsSource = @($ev.TopErrors)
        $d.DEvTab.Header = " Ereignisse ($([int]$ev.SystemErrors + [int]$ev.AppErrors)) "
    }
    else { $d.DEvSum.Text = 'keine Ereignisdaten - bitte "Aktualisieren" (ab v3.6 erfasst)'; $d.DEvents.ItemsSource = @() }
    $d.SwAll = @($o.Software)
    $d.DSwTab.Header = " Software ($(@($o.Software).Count)) "
    Set-DetailSwFilter
}
function Set-DetailSwFilter {
    $d = $script:detail; $f = $d.DSwFilter.Text
    $d.DSoftware.ItemsSource = @($d.SwAll | Where-Object { -not $f -or "$($_.Name) $($_.Publisher) $($_.Version)" -like "*$f*" })
}
function Start-DetailRefresh {
    $d = $script:detail
    $d.DState.Text = 'frage live ab …'; $d.DRefresh.IsEnabled = $false
    Start-Detached -Command 'Get-DUSystemInfo' -Params @{ ComputerName = @($d.Target); ConfigPath = $ui.TxtConfig.Text } -OnDone {
        param($out)
        $d = $script:detail
        if (-not $d -or -not $d.Window.IsVisible) { return }
        $d.DRefresh.IsEnabled = $true
        $o = @($out | Where-Object { $_ -and $_.ComputerName })[0]
        if ($o) { Update-DetailView $o; $d.DState.Text = if ($o.Source -eq 'live') { "aktualisiert $(Get-Date -Format 'HH:mm:ss')" } else { "offline - gespeicherter Stand ($($o.Source))" } }
        else { $d.DState.Text = 'nicht erreichbar und nichts gespeichert (Details im Protokoll)' }
    }
}
function Show-EventText($Ev, [string]$Computer) {
    # vollständiger Ereignistext zum Lesen/Kopieren + Suche zur Ereignis-ID auf Microsoft Learn
    $txt = if ($Ev.MessageFull) { [string]$Ev.MessageFull } else { [string]$Ev.Message }
    if (-not $Ev.MessageFull) { $txt += "`r`n`r`n(Hinweis: gespeicherte Daten aus einer älteren Version enthalten nur den Anfang der Meldung - bitte 'Aktualisieren (live)'.)" }
    $url = "https://learn.microsoft.com/en-us/search/?terms=$([uri]::EscapeDataString("Event ID $($Ev.Id) $($Ev.Source)"))"
    $x = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="Ereignis" Height="460" Width="760" WindowStartupLocation="CenterOwner" FontFamily="Segoe UI" FontSize="13" ResizeMode="CanResizeWithGrip">
  <DockPanel Margin="10">
    <TextBlock Name="EHead" DockPanel.Dock="Top" FontWeight="SemiBold" TextWrapping="Wrap" Margin="0,0,0,8"/>
    <WrapPanel DockPanel.Dock="Bottom" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,8,0,0">
      <Button Name="ELearn" Content="Auf Microsoft Learn suchen" Padding="10,4" Margin="0,0,8,4"/>
      <Button Name="ECopy" Content="Kopieren" Padding="10,4" Margin="0,0,8,4"/>
      <Button Name="EClose" Content="Schließen" Padding="12,4" IsCancel="True"/>
    </WrapPanel>
    <TextBox Name="EText" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto" FontFamily="Consolas" FontSize="12" Background="#F8FAFC" Padding="6"/>
  </DockPanel>
</Window>
'@
    $w = New-DUWindow $x
    $w.Window.Title = "Ereignis $($Ev.Id) - $Computer"
    $w.EHead.Text = "$($Ev.Log) | $($Ev.Source) | ID $($Ev.Id) | $($Ev.Count)x, zuletzt $($Ev.Last)"
    $w.EText.Text = $txt
    $w.Window.Tag = @{ Url = $url; Text = "$($w.EHead.Text)`r`n`r`n$txt" }
    $w.ELearn.Add_Click({ Start-Process ([System.Windows.Window]::GetWindow($this).Tag.Url) })
    $w.ECopy.Add_Click({ [System.Windows.Clipboard]::SetText([System.Windows.Window]::GetWindow($this).Tag.Text) })
    $w.EClose.Add_Click({ [System.Windows.Window]::GetWindow($this).Close() })
    [void]$w.Window.ShowDialog()
}
function Show-SystemDetail([string]$Target) {
    if (-not $Target) { return }
    $script:detail = New-DUWindow $detailXaml
    $d = $script:detail
    $d.Target = $Target; $d.SwAll = @()
    $d.Window.Title = "Systemdetails - $(($Target -split '\.')[0])"
    $d.DTitle.Text = ($Target -split '\.')[0]
    try { $c = @(Get-DUSystemInfo -ComputerName $Target -ConfigPath $ui.TxtConfig.Text -Cached 3>$null)[0]; if ($c) { Update-DetailView $c } } catch { }
    $d.DRefresh.Add_Click({ Start-DetailRefresh })
    $d.DSwFilter.Add_TextChanged({ Set-DetailSwFilter })
    $d.DWarranty.Add_Click({ if ($script:detail.WarrantyUrl) { Start-Process $script:detail.WarrantyUrl } })
    $d.DRemote.ContextMenu = New-RemoteContextMenu { $script:detail.Target }
    $d.DRemote.Add_Click({ $cm = $script:detail.DRemote.ContextMenu; $cm.PlacementTarget = $script:detail.DRemote; $cm.Placement = 'Bottom'; $cm.IsOpen = $true })
    $d.DRestart.Add_Click({ try { Start-PowerNow 'Restart' @($script:detail.Target) } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
    $d.DShutdown.Add_Click({ try { Start-PowerNow 'Shutdown' @($script:detail.Target) } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
    $d.DExport.Add_Click({ try { Show-SystemExport @($script:detail.Target) } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
    $d.DWake.Add_Click({ Start-Detached -Command 'Send-DUWakeOnLan' -Params @{ ComputerName = @($script:detail.Target); ConfigPath = $ui.TxtConfig.Text } -Label "Wecke $($script:detail.Target) …"; $script:detail.DState.Text = 'Magic Packet gesendet (Protokoll) - in 1-2 Min. "Aktualisieren"' })
    $d.DRbPlan.Add_Click({ Start-Detached -Command 'Get-DURebootSchedule' -Params @{ ComputerName = @($script:detail.Target); ConfigPath = $ui.TxtConfig.Text } -OnDone {
        param($out) $r = @($out)[0]; if ($r -and $script:detail.Window.IsVisible) { $script:detail.DState.Text = [string]$r.Message } } })
    $d.DReport.Add_Click({ Start-Detached -Command 'Export-DUSystemReport' -Params @{ ComputerName = @($script:detail.Target); ConfigPath = $ui.TxtConfig.Text } -OnDone {
        param($out) $f = @($out | Where-Object { $_ -is [IO.FileInfo] -or $_.FullName })[0]; if ($f) { Start-Process $f.FullName } } })
    $d.DHistory.Add_Click({ Start-Detached -Command 'Get-DUUpdateHistory' -Params @{ ComputerName = @($script:detail.Target); ConfigPath = $ui.TxtConfig.Text; Max = 200 } -OnDone {
        param($out) Show-TableWindow "Update-Verlauf - $(($script:detail.Target -split '\.')[0])" @($out) @('Date', 'Source', 'Title', 'KB', 'Operation', 'Result', 'HResult') } })
    $d.DSwUninstall.Add_Click({ try {
        $rows = @($script:detail.DSoftware.SelectedItems)
        if (-not $rows) { [System.Windows.MessageBox]::Show('Bitte im Reiter Software Programme markieren (Strg/Umschalt für mehrere).', 'WinDomain Toolkit') | Out-Null; return }
        $names = @($rows | ForEach-Object { if ($_.Msi -eq $true -or $_.Msi -eq 'True') { $_.Key } else { $_.Name } })
        Start-SoftwareUninstall @($script:detail.Target) $names (@($rows | ForEach-Object Name))
    } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
    $d.DSwInstall.Add_Click({ try { Show-SoftwareInstall @($script:detail.Target) } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
    $d.DEvents.Add_MouseDoubleClick({ try { $e = $script:detail.DEvents.SelectedItem; if ($e) { Show-EventText $e (($script:detail.Target -split '\.')[0]) } } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
    $d.Window.Add_ContentRendered({ Start-DetailRefresh })
    [void]$d.Window.ShowDialog()
}
$ui.MnuSysInfo.Add_Click({ try {
    $c = $ui.GridClients.SelectedItem
    if (-not $c) { $c = @(Get-SelectedClients)[0] }
    if (-not $c) { Add-Log 'Bitte einen Computer markieren.'; return }
    Show-SystemDetail $c.Target
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.GridClients.Add_MouseDoubleClick({ param($s, $e) try {
    $src = $e.OriginalSource
    while ($src -and -not ($src -is [System.Windows.Controls.DataGridRow])) {
        if ($src -is [System.Windows.Controls.CheckBox]) { return }
        $src = [System.Windows.Media.VisualTreeHelper]::GetParent($src)
    }
    if ($src -and $src.Item -and $src.Item.Target) { Show-SystemDetail $src.Item.Target }
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuSysCollect.Add_Click({ try {
    $sel = @(Get-SelectedClients); if (-not (Test-Targets $sel)) { return }
    Start-Background -Command 'Get-DUSystemInfo' -Params @{ ComputerName = @($sel.Target); ConfigPath = $ui.TxtConfig.Text } -Label "Erfasse Systemdetails von $($sel.Count) Computern …" `
        -OnDone { param($out) Add-Log "Systemdetails: $(@($out | Where-Object { $_.Source -eq 'live' }).Count) live erfasst, gespeichert unter Cache\Systems. Doppelklick auf einen Computer zeigt sie an." }
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuSysReport.Add_Click({ try {
    $sel = @(Get-SelectedClients); if (-not (Test-Targets $sel)) { return }
    $a = [System.Windows.MessageBox]::Show("Systembericht für $($sel.Count) Computer.`n`nJa = jetzt live neu erfassen`nNein = gespeicherten Stand verwenden", 'Systembericht', 'YesNoCancel', 'Question')
    if ($a -eq 'Cancel') { return }
    Start-Detached -Command 'Export-DUSystemReport' -Params @{ ComputerName = @($sel.Target); ConfigPath = $ui.TxtConfig.Text; Refresh = ($a -eq 'Yes') } -Label 'Erstelle Systembericht …' `
        -OnDone { param($out) $f = @($out | Where-Object { $_.FullName })[0]; if ($f) { Start-Process $f.FullName } }
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })

# --- Export der Systemdetails (ein Rechner / angehakte / alle) ---
$sysExportXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="Systemdetails exportieren" Height="460" Width="560" WindowStartupLocation="CenterOwner" ResizeMode="NoResize" FontFamily="Segoe UI" FontSize="13" Background="#F3F5F8">
  <StackPanel Margin="14">
    <TextBlock Text="Welche Rechner?" FontWeight="SemiBold" Margin="0,0,0,4"/>
    <RadioButton Name="XOne" Margin="0,2"/>
    <RadioButton Name="XSel" Margin="0,2"/>
    <RadioButton Name="XAll" Margin="0,2"/>
    <TextBlock Text="Format" FontWeight="SemiBold" Margin="0,12,0,4"/>
    <WrapPanel>
      <CheckBox Name="XHtml" Content="HTML-Bericht" IsChecked="True" Margin="0,0,16,0"/>
      <CheckBox Name="XCsv" Content="CSV-Paket für Excel (Übersicht, Laufwerke, Festplatten, RAM, USB, Netzwerk, Software)" IsChecked="True" Margin="0,0,0,0"/>
      <CheckBox Name="XPdf" Content="PDF (über Edge)" IsChecked="True" Margin="0,4,16,0"/>
      <CheckBox Name="XJson" Content="JSON (Rohdaten)" Margin="0,4,0,0"/>
    </WrapPanel>
    <CheckBox Name="XRefresh" Content="Vorher live neu abfragen (sonst gespeicherter Stand)" Margin="0,12,0,0"/>
    <CheckBox Name="XDomain" Content="Netzwerk &amp; Domäne einbeziehen (AD, OUs, Gruppen, Benutzer, GPOs, DHCP, DNS, Zertifikate, Netzwerkscan)" Margin="0,6,0,0"/>
    <TextBlock Text="Zielordner (leer = Report-Ordner):" Margin="0,12,0,4"/>
    <DockPanel>
      <Button Name="XBrowse" DockPanel.Dock="Right" Content="…" Width="34" Margin="6,0,0,0"/>
      <TextBox Name="XPath" Padding="3"/>
    </DockPanel>
    <WrapPanel Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,16,0,0">
      <Button Name="XGo" Content="Exportieren" Padding="14,4" Margin="0,0,6,4" Background="#2B579A" Foreground="White" FontWeight="SemiBold" IsDefault="True"/>
      <Button Name="XCancel" Content="Abbrechen" Padding="14,4" IsCancel="True"/>
    </WrapPanel>
  </StackPanel>
</Window>
'@
function Show-SystemExport([string[]]$Preset) {
    $script:sx = New-DUWindow $sysExportXaml
    $x = $script:sx
    $cur = if ($Preset) { $Preset[0] } elseif ($ui.GridClients.SelectedItem) { $ui.GridClients.SelectedItem.Target } else { '' }
    $sel = @(Get-SelectedClients)
    $x.Cur = $cur; $x.Sel = @($sel.Target)
    $x.XOne.Content = if ($cur) { "Nur dieser Rechner: $(($cur -split '\.')[0])" } else { 'Einzelner Rechner (keiner markiert)' }
    $x.XOne.IsEnabled = [bool]$cur
    $x.XSel.Content = "Angehakte Rechner ($($sel.Count))"; $x.XSel.IsEnabled = $sel.Count -gt 0
    $x.XAll.Content = 'Alle Rechner mit gespeicherten Systemdetails'
    if ($Preset -or ($cur -and $sel.Count -le 1)) { $x.XOne.IsChecked = $true } elseif ($sel.Count) { $x.XSel.IsChecked = $true } else { $x.XAll.IsChecked = $true }
    $x.XBrowse.Add_Click({
        Add-Type -AssemblyName System.Windows.Forms
        $fb = New-Object System.Windows.Forms.FolderBrowserDialog; $fb.Description = 'Zielordner für den Export'
        if ($fb.ShowDialog() -eq 'OK') { $script:sx.XPath.Text = $fb.SelectedPath }
    })
    $x.XGo.Add_Click({ try {
        $x = $script:sx
        $fmt = @(); if ($x.XHtml.IsChecked) { $fmt += 'Html' }; if ($x.XCsv.IsChecked) { $fmt += 'Csv' }; if ($x.XPdf.IsChecked) { $fmt += 'Pdf' }; if ($x.XJson.IsChecked) { $fmt += 'Json' }
        if (-not $fmt) { [System.Windows.MessageBox]::Show('Bitte mindestens ein Format wählen.', 'Export') | Out-Null; return }
        $p = @{ ConfigPath = $ui.TxtConfig.Text; Format = $fmt; Open = $true; Refresh = [bool]$x.XRefresh.IsChecked; IncludeDomain = [bool]$x.XDomain.IsChecked }
        if ($x.XAll.IsChecked) { $p.All = $true; $what = 'alle Rechner' }
        elseif ($x.XSel.IsChecked) { $p.ComputerName = $x.Sel; $what = "$($x.Sel.Count) Rechner" }
        else { $p.ComputerName = @($x.Cur); $what = ($x.Cur -split '\.')[0] }
        if ($x.XPath.Text.Trim()) {
            $p.Path = Join-Path $x.XPath.Text.Trim() ("Systemdetails_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmm'))
        }
        $x.Window.Close()
        Start-Detached -Command 'Export-DUSystemData' -Params $p -Label "Exportiere Systemdetails ($what, $($fmt -join '+')) …"
    } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
    [void]$x.Window.ShowDialog()
}
$ui.MnuSysExport.Add_Click({ try { Show-SystemExport } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })

# --- Netzwerk & Domäne (Dokumentation) ---
$script:dd = @{ Doc = $null; Rows = @(); Cols = @() }
$ddViews = [ordered]@{
    'Netzwerkgeräte (Scan)'      = @{ P = 'Network'; C = 'Network', 'IP', 'Name', 'Mac', 'Vendor', 'Type', 'Model', 'IsGateway', 'InAD', 'Services', 'WebUrl' }
    'Änderungen seit letztem Scan' = @{ P = 'Changes'; C = 'Kind', 'IP', 'Name', 'Mac', 'Vendor', 'Type', 'Detail', 'Time' }
    'Bekannte Geräte (Freigabe)' = @{ P = '_Known'; C = 'Key', 'IP', 'Name', 'Vendor', 'Type', 'Approved', 'Note', 'FirstSeen', 'LastSeen' }
    'Drucker (SNMP)'             = @{ P = '_Printers'; C = 'IP', 'Name', 'Model', 'Serial', 'PageCount', 'Supplies', 'SnmpLocation', 'WebUrl' }
    'Netze'                      = @{ P = 'Networks'; C = 'Network', 'Source', 'GatewayStatus', 'Scanned', 'ScannedBy', 'Devices', 'ScanNote' }
    'Gateways'                   = @{ P = 'Gateways'; C = 'IP', 'Name', 'Mac', 'Reachable', 'Networks', 'Source', 'OpenPorts', 'WebUrl' }
    'Domänencontroller / FSMO'   = @{ P = 'DomainControllers'; C = 'Name', 'IP', 'Site', 'OS', 'GlobalCatalog', 'FSMO' }
    'Standorte / Subnetze'       = @{ P = 'Sites'; C = 'Name', 'Subnets', 'Servers' }
    'OU-Struktur'                = @{ P = 'OUs'; C = 'Path', 'Users', 'Computers', 'Gpos', 'BlockInheritance', 'Description' }
    'Gruppenrichtlinien (GPOs)'  = @{ P = 'Gpos'; C = 'Name', 'Status', 'LinkedTo', 'Created', 'Changed' }
    'Benutzer'                   = @{ P = 'Users'; C = 'Login', 'Name', 'Enabled', 'LastLogon', 'InactiveDays', 'PasswordNeverExpires', 'Department', 'OU' }
    'Gruppen'                    = @{ P = 'Groups'; C = 'Name', 'Scope', 'Type', 'Members', 'MemberNames', 'OU' }
    'Privilegierte Gruppen'      = @{ P = 'PrivilegedGroups'; C = 'Group', 'Count', 'Members' }
    'Computerkonten'             = @{ P = 'Computers'; C = 'Name', 'Role', 'OS', 'OSVersion', 'Enabled', 'LastLogon', 'OU' }
    'DHCP-Bereiche'              = @{ P = '_DhcpScopes'; C = 'Server', 'Scope', 'Mask', 'Router', 'State', 'Name', 'Comment' }
    'DHCP-Leases'                = @{ P = '_DhcpLeases'; C = 'Server', 'IP', 'Name', 'Mac' }
    'DNS-Zonen'                  = @{ P = 'DnsZones'; C = 'Name', 'Partition', 'Type', 'DynamicUpdate', 'Records' }
    'DNS-Einträge'               = @{ P = 'DnsRecords'; C = 'Zone', 'Name', 'IP' }
    'Zertifizierungsstellen'     = @{ P = 'CertificateAuthorities'; C = 'Name', 'Host', 'ValidUntil', 'KeyAlgorithm', 'TemplateCount' }
    'Zertifikatvorlagen'         = @{ P = 'CertificateTemplates'; C = 'DisplayName', 'Name', 'Version', 'Published', 'Changed' }
    'Hinweise der Erfassung'     = @{ P = '_Warnings'; C = 'Hinweis' }
}
foreach ($k in $ddViews.Keys) { [void]$ui.CmbDdView.Items.Add($k) }
$ui.CmbDdView.SelectedIndex = 0
function Get-DdCacheFile {
    $cfg = Get-Config
    $c = if ($cfg.Vulnerability.CachePath) { $cfg.Vulnerability.CachePath } else { Join-Path (Split-Path $cfg.Reporting.OutputPath -Parent) 'Cache' }
    Join-Path (Join-Path $c 'Domain') 'domain.json'
}
function Update-DdFilter {
    $f = $ui.TxtDdFilter.Text; $cols = $script:dd.Cols
    $v = @($script:dd.Rows | Where-Object { $row = $_; -not $f -or ((@($cols | ForEach-Object { [string]$row.$_ })) -join ' ') -like "*$f*" })
    $ui.GridDd.ItemsSource = $v; $ui.TxtDdCount.Text = "$($v.Count) von $(@($script:dd.Rows).Count)"
}
function Update-DdView {
    $doc = $script:dd.Doc; $ui.GridDd.Columns.Clear()
    if (-not $doc -or -not $ui.CmbDdView.SelectedItem) { $ui.GridDd.ItemsSource = $null; return }
    $v = $ddViews[[string]$ui.CmbDdView.SelectedItem]
    $rows = switch ($v.P) {
        '_DhcpScopes' { foreach ($s in @($doc.Dhcp)) { foreach ($x in @($s.Scopes)) { [pscustomobject]@{ Server = $s.Server; Scope = $x.Scope; Mask = $x.Mask; Router = $x.Router; State = $x.State; Name = $x.Name; Comment = $x.Comment } } } }
        '_DhcpLeases' { foreach ($s in @($doc.Dhcp)) { foreach ($x in @($s.Leases)) { [pscustomobject]@{ Server = $s.Server; IP = $x.IP; Name = $x.Name; Mac = $x.Mac } } } }
        '_Warnings'   { foreach ($w in @($doc.Warnings)) { [pscustomobject]@{ Hinweis = $w } } }
        '_Known'      { try { @(Get-DUKnownDevice -ConfigPath $ui.TxtConfig.Text) } catch { @() } }
        '_Printers'   { @($doc.Network | Where-Object { $_.Supplies -or $_.Serial -or $_.Type -eq 'Drucker' }) }
        default       { @($doc.($v.P)) }
    }
    if ($v.P -in 'Network', 'Gateways', '_Printers') {
        foreach ($r in @($rows)) { if ($r -and -not $r.WebUrl) { $r | Add-Member -NotePropertyName WebUrl -NotePropertyValue ((Get-DUWebUrl -IP $r.IP -OpenPorts $r.OpenPorts) -join ' ') -Force } }
    }
    $heads = @{ WebUrl = 'Weboberfläche (Doppelklick)'; Network = 'Netz'; IsGateway = 'Gateway'; Source = 'Quelle'; GatewayStatus = 'Gateway'; Scanned = 'gescannt'; ScannedBy = 'gescannt von'; ScanNote = 'Hinweis'; Devices = 'Geräte'; Reachable = 'erreichbar'; Networks = 'Netze'; Router = 'Gateway'; IP = 'IP'; Mac = 'MAC'; Type = 'Typ'; InAD = 'im AD'; OpenPorts = 'offene Ports'; Site = 'Standort'; OS = 'Betriebssystem'; GlobalCatalog = 'GC'; FSMO = 'FSMO-Rollen'
                Subnets = 'Subnetze'; Servers = 'Server'; Path = 'OU'; Users = 'Benutzer'; Computers = 'Computer'; Gpos = 'GPOs'; BlockInheritance = 'Vererbung blockiert'; Description = 'Beschreibung'
                LinkedTo = 'verknüpft mit'; Created = 'erstellt'; Changed = 'geändert'; Enabled = 'aktiv'; LastLogon = 'letzte Anmeldung'; InactiveDays = 'Tage inaktiv'; PasswordNeverExpires = 'Kennwort läuft nie ab'
                Department = 'Abteilung'; Scope = 'Bereich'; Members = 'Mitglieder'; MemberNames = 'Mitgliedsnamen'; Group = 'Gruppe'; Count = 'Anzahl'; Role = 'Rolle'; OSVersion = 'Version'; Mask = 'Maske'
                State = 'Status'; Comment = 'Kommentar'; Partition = 'gespeichert in'; DynamicUpdate = 'dyn. Update'; Records = 'Einträge'; Zone = 'Zone'; Host = 'Server'; ValidUntil = 'gültig bis'
                KeyAlgorithm = 'Schlüssel'; TemplateCount = 'Vorlagen'; DisplayName = 'Vorlage'; Version = 'Schema'; Published = 'veröffentlicht' }
    foreach ($c in $v.C) {
        $col = New-Object System.Windows.Controls.DataGridTextColumn
        $col.Header = if ($heads[$c]) { $heads[$c] } else { $c }; $col.Binding = New-Object System.Windows.Data.Binding $c
        if ($c -in 'MemberNames', 'LinkedTo', 'Gpos', 'Hinweis', 'Description', 'FSMO', 'OpenPorts', 'Comment', 'WebUrl', 'ScanNote') { $col.Width = New-Object System.Windows.Controls.DataGridLength(1, 'Star') }
        $ui.GridDd.Columns.Add($col)
    }
    $script:dd.Rows = @($rows | Where-Object { $_ }); $script:dd.Cols = $v.C
    Update-DdFilter
}
function New-DdKpi([string]$Label, $Value, [string]$Color = '#2B579A') {
    $b = New-Object System.Windows.Controls.Border
    $b.Background = 'White'; $b.BorderBrush = $Color; $b.BorderThickness = '4,1,1,1'; $b.Padding = '10,4'; $b.Margin = '0,0,6,6'; $b.MinWidth = 92
    $sp = New-Object System.Windows.Controls.StackPanel
    $t1 = New-Object System.Windows.Controls.TextBlock; $t1.Text = [string]$Value; $t1.FontSize = 20; $t1.FontWeight = 'SemiBold'; $t1.Foreground = '#1F4E79'
    $t2 = New-Object System.Windows.Controls.TextBlock; $t2.Text = $Label; $t2.Foreground = '#555'
    [void]$sp.Children.Add($t1); [void]$sp.Children.Add($t2); $b.Child = $sp; $b
}
function Import-DdDoc {
    $f = Get-DdCacheFile
    if (-not (Test-Path $f)) { $script:dd.Doc = $null; $ui.TxtDdStand.Text = 'Noch nicht erfasst - "Erfassen" klicken (auf einem Domänenmitglied, als Domänen-Admin).'; $ui.PnlDdKpi.Items.Clear(); Update-DdView; return }
    $doc = Get-Content $f -Raw -Encoding UTF8 | ConvertFrom-Json
    $script:dd.Doc = $doc
    $ui.TxtDdStand.Text = "Domäne $($doc.Domain.Name) - Stand $(Format-DUDate $doc.Collected) - $($doc.CollectedBy)$(if (@($doc.Warnings).Count) { " - $(@($doc.Warnings).Count) Hinweise" })"
    $ui.PnlDdKpi.Items.Clear()
    $u = @($doc.Users); $inact = @($u | Where-Object { $_.Enabled -and ($null -eq $_.InactiveDays -or $_.InactiveDays -gt 90) }).Count
    $k = @( (New-DdKpi 'DCs' @($doc.DomainControllers).Count), (New-DdKpi 'OUs' @($doc.OUs).Count), (New-DdKpi 'GPOs' @($doc.Gpos).Count),
            (New-DdKpi 'Benutzer aktiv' @($u | Where-Object Enabled).Count '#43A047'), (New-DdKpi 'inaktiv > 90 Tage' $inact '#F9A825'),
            (New-DdKpi 'Gruppen' @($doc.Groups).Count), (New-DdKpi 'Computer' @($doc.Computers).Count),
            (New-DdKpi 'DHCP-Leases' ((@($doc.Dhcp | ForEach-Object { @($_.Leases).Count }) | Measure-Object -Sum).Sum) '#2E7D32'),
            (New-DdKpi 'DNS-Zonen' @($doc.DnsZones).Count), (New-DdKpi 'CAs' @($doc.CertificateAuthorities).Count '#7B5EA7'),
            (New-DdKpi 'Netze' @($doc.Networks).Count '#B26A00'), (New-DdKpi 'Gateways' @($doc.Gateways).Count '#C62828'),
            (New-DdKpi 'Geräte im Netz' @($doc.Network | Where-Object { $_.Type -notlike '*keine Ping*' }).Count '#B26A00'), (New-DdKpi 'davon nicht im AD' @($doc.Network | Where-Object { -not $_.InAD -and -not $_.IsGateway }).Count '#E53935') )
    foreach ($x in $k) { [void]$ui.PnlDdKpi.Items.Add($x) }
    Update-DdView
}
function Start-DdCollect([bool]$Scan) {
    if (@($script:detached | Where-Object { $_.Kind -eq 'dd' }).Count) { Add-Log 'Erfassung Netzwerk & Domäne läuft bereits …'; return }
    $ui.BtnDdScan.IsEnabled = $false; $ui.BtnDdQuick.IsEnabled = $false
    $ui.TxtDdStand.Text = if ($Scan) { 'Erfasse AD, DHCP, DNS, Zertifikate und scanne alle bekannten Netze (Netzwerkkarten, AD-Standorte, DHCP, Routen) - kann einige Minuten dauern …' } else { 'Erfasse AD, DHCP, DNS und Zertifikate …' }
    Start-Detached -Command 'Get-DUDomainDoc' -Params @{ ConfigPath = $ui.TxtConfig.Text; NoNetworkScan = (-not $Scan) } -Label "Dokumentation Netzwerk & Domäne wird erfasst$(if ($Scan) { ' (mit Netzwerkscan)' }) …" -OnDone {
        param($out) $ui.BtnDdScan.IsEnabled = $true; $ui.BtnDdQuick.IsEnabled = $true
        try { Import-DdDoc } catch { Add-Log "FEHLER: $($_.Exception.Message)" }
        if ($script:lastDetachedError) { $ui.TxtDdStand.Text = "Fehler: $script:lastDetachedError" }
    }
    $script:detached[$script:detached.Count - 1].Kind = 'dd'
}
function Start-DdExport([string[]]$Format = @('Html', 'Pdf', 'Csv'), [bool]$Open = $true) {
    if (-not (Test-Path (Get-DdCacheFile))) { [System.Windows.MessageBox]::Show('Bitte zuerst "Erfassen" ausführen.', 'Netzwerk & Domäne') | Out-Null; return }
    Start-Detached -Command 'Export-DUDomainDoc' -Params @{ ConfigPath = $ui.TxtConfig.Text; Format = $Format; Open = $Open } -Label "Exportiere Dokumentation Netzwerk & Domäne ($($Format -join '+')) …"
}
function Show-DdExport {
    $x = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="Dokumentation Netzwerk &amp; Domäne exportieren" Height="270" Width="460" WindowStartupLocation="CenterOwner" ResizeMode="NoResize" FontFamily="Segoe UI" FontSize="13" Background="#F3F5F8">
  <StackPanel Margin="14">
    <TextBlock Text="Format" FontWeight="SemiBold" Margin="0,0,0,4"/>
    <CheckBox Name="EHtml" Content="HTML-Bericht mit Grafiken" IsChecked="True" Margin="0,2"/>
    <CheckBox Name="EPdf" Content="PDF (über Edge)" IsChecked="True" Margin="0,2"/>
    <CheckBox Name="ECsv" Content="CSV-Paket für Excel (15 Tabellen)" IsChecked="True" Margin="0,2"/>
    <CheckBox Name="EJson" Content="JSON (Rohdaten)" Margin="0,2"/>
    <WrapPanel Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,16,0,0">
      <Button Name="EGo" Content="Exportieren" Padding="14,4" Margin="0,0,6,4" Background="#2B579A" Foreground="White" FontWeight="SemiBold" IsDefault="True"/>
      <Button Name="ECancel" Content="Abbrechen" Padding="14,4" IsCancel="True"/>
    </WrapPanel>
  </StackPanel>
</Window>
'@
    $script:dx = New-DUWindow $x
    $script:dx.EGo.Add_Click({ $e = $script:dx; $fmt = @()
        if ($e.EHtml.IsChecked) { $fmt += 'Html' }; if ($e.EPdf.IsChecked) { $fmt += 'Pdf' }; if ($e.ECsv.IsChecked) { $fmt += 'Csv' }; if ($e.EJson.IsChecked) { $fmt += 'Json' }
        if (-not $fmt) { return }; $e.Window.Close(); Start-DdExport $fmt })
    [void]$script:dx.Window.ShowDialog()
}
$ui.BtnDdScan.Add_Click({ try { Start-DdCollect $true } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.BtnDdQuick.Add_Click({ try { Start-DdCollect $false } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuDdScan.Add_Click({ try { $ui.Tabs.SelectedItem = $ui.TabDomain; Start-DdCollect $true } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.BtnDdOpen.Add_Click({ try { Start-DdExport @('Html') } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuDdOpen.Add_Click({ try { Start-DdExport @('Html') } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.BtnDdExport.Add_Click({ try { Show-DdExport } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuDdExport.Add_Click({ try { Show-DdExport } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.CmbDdView.Add_SelectionChanged({ $window.Dispatcher.BeginInvoke([action] { Update-DdView }) | Out-Null })
$ui.TxtDdFilter.Add_TextChanged({ Update-DdFilter })

# Weboberfläche eines gescannten Geräts öffnen (Doppelklick / Rechtsklick)
function Open-DdWeb([switch]$All) {
    $it = $ui.GridDd.SelectedItem
    if (-not $it -or -not ($it.PSObject.Properties.Name -contains 'WebUrl')) { return }
    $urls = @(([string]$it.WebUrl) -split '\s+' | Where-Object { $_ })
    if (-not $urls) { Add-Log "$($it.IP) : keine Weboberfläche gefunden (offene Ports: $($it.OpenPorts))"; return }
    foreach ($u in $(if ($All) { $urls } else { $urls[0] })) { Add-Log "Öffne Weboberfläche $u"; Start-Process $u }
}
$ddCtx = New-Object System.Windows.Controls.ContextMenu
$ddM1 = New-Object System.Windows.Controls.MenuItem; $ddM1.Header = 'Weboberfläche öffnen'; $ddM1.FontWeight = 'SemiBold'
$ddM2 = New-Object System.Windows.Controls.MenuItem; $ddM2.Header = 'Alle Weboberflächen öffnen (http und https)'
$ddM3 = New-Object System.Windows.Controls.MenuItem; $ddM3.Header = 'IP-Adresse kopieren'
$ddM4 = New-Object System.Windows.Controls.MenuItem; $ddM4.Header = 'Als Computer in die Liste übernehmen'
$ddM5 = New-Object System.Windows.Controls.MenuItem; $ddM5.Header = 'Gerät als bekannt freigeben (keine Meldung mehr) …'
$ddM6 = New-Object System.Windows.Controls.MenuItem; $ddM6.Header = 'Freigabe zurücknehmen'
foreach ($mi in $ddM1, $ddM2, $ddM3, $ddM4, $ddM5, $ddM6) { [void]$ddCtx.Items.Add($mi) }
$ui.GridDd.ContextMenu = $ddCtx
$ddCtx.Add_Opened({
    $it = $ui.GridDd.SelectedItem; $hasIp = $it -and ($it.PSObject.Properties.Name -contains 'IP')
    $urls = if ($hasIp -and ($it.PSObject.Properties.Name -contains 'WebUrl')) { @(([string]$it.WebUrl) -split '\s+' | Where-Object { $_ }) } else { @() }
    $ddM1.IsEnabled = $urls.Count -gt 0; $ddM2.IsEnabled = $urls.Count -gt 1
    $ddM1.Header = if ($urls) { "Weboberfläche öffnen ($($urls[0]))" } else { 'Weboberfläche öffnen (keine gefunden)' }
    $ddM3.IsEnabled = $hasIp; $ddM4.IsEnabled = $hasIp; $ddM5.IsEnabled = $hasIp; $ddM6.IsEnabled = $hasIp
})
function Get-DdDeviceKey($it) { if ($it.Key) { [string]$it.Key } elseif ($it.Mac -and $it.Mac -notmatch '^(00-){5}00$') { 'MAC:' + ([string]$it.Mac).ToUpper() } else { 'IP:' + $it.IP } }
$ddM5.Add_Click({ try {
    $it = $ui.GridDd.SelectedItem; $k = Get-DdDeviceKey $it
    if ([System.Windows.MessageBox]::Show("Gerät $k`n$($it.IP) $($it.Name) $($it.Vendor)`n`nals bekannt freigeben? Es wird dann nicht mehr als unbekannt gemeldet.", 'Gerät freigeben', 'YesNo', 'Question', 'No') -ne 'Yes') { return }
    $note = Show-Input "Notiz zum Gerät (optional, z. B. 'Drucker Empfang'):" 'Gerät freigeben' ([string]$it.Note)
    Set-DUKnownDevice -Key $k -Approved -Note $note -ConfigPath $ui.TxtConfig.Text; Update-DdView
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ddM6.Add_Click({ try { Set-DUKnownDevice -Key (Get-DdDeviceKey $ui.GridDd.SelectedItem) -ConfigPath $ui.TxtConfig.Text; Update-DdView } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ddM1.Add_Click({ try { Open-DdWeb } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ddM2.Add_Click({ try { Open-DdWeb -All } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ddM3.Add_Click({ try { [System.Windows.Clipboard]::SetText([string]$ui.GridDd.SelectedItem.IP) } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ddM4.Add_Click({ try {
    $it = $ui.GridDd.SelectedItem; $t = if ($it.Name) { [string]$it.Name } else { [string]$it.IP }
    if (@($clients | Where-Object { $_.Target -eq $t -or $_.Name -eq ($t -split '\.')[0] })) { Add-Log "$t ist bereits in der Computerliste."; return }
    $c = New-Object DUGui34.ClientItem; $c.Target = $t; $c.Name = ($t -split '\.')[0]; $c.Role = 'Manuell'; $c.OS = [string]$it.Type; $c.Selected = $false
    $clients.Add($c); Update-Counters; Add-Log "$t in die Computerliste übernommen (Reiter ①)."
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.GridDd.Add_MouseDoubleClick({ param($sender, $e)
    try { if ($e.OriginalSource -is [System.Windows.FrameworkElement] -and $e.OriginalSource.DataContext -eq $ui.GridDd.SelectedItem) { Open-DdWeb } } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.Tabs.Add_SelectionChanged({ param($sender, $e) if ($e.OriginalSource -eq $ui.Tabs -and $ui.Tabs.SelectedItem -eq $ui.TabDomain -and -not $script:dd.Doc) { try { Import-DdDoc } catch { Add-Log "FEHLER: $($_.Exception.Message)" } } })

# =============================================================================
# Einfache Tabellenansicht mit Filter + CSV-Export
# =============================================================================
function Show-TableWindow([string]$Title, [object[]]$Rows, [string[]]$Columns) {
    $x = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="T" Height="650" Width="1100" WindowStartupLocation="CenterOwner" FontFamily="Segoe UI" FontSize="13">
  <DockPanel Margin="8">
    <DockPanel DockPanel.Dock="Top" Margin="0,0,0,6">
      <Button Name="TExport" DockPanel.Dock="Right" Content="Als CSV speichern …" Padding="10,3" Margin="6,0,0,0"/>
      <TextBlock Name="TCount" DockPanel.Dock="Right" VerticalAlignment="Center" Margin="10,0,0,0"/>
      <TextBlock Text="Filter:" VerticalAlignment="Center" Margin="0,0,6,0"/>
      <TextBox Name="TFilter" Padding="3"/>
    </DockPanel>
    <DataGrid Name="TGrid" AutoGenerateColumns="False" IsReadOnly="True" Background="White" RowHeaderWidth="0" AlternatingRowBackground="#F8FAFC"/>
  </DockPanel>
</Window>
'@
    $script:tbl = New-DUWindow $x
    $t = $script:tbl
    $t.Window.Title = $Title; $t.All = @($Rows); $t.Cols = $Columns
    foreach ($c in $Columns) {
        $col = New-Object System.Windows.Controls.DataGridTextColumn
        $col.Header = $c; $col.Binding = New-Object System.Windows.Data.Binding $c
        if ($c -in 'Name', 'Title', 'Software') { $col.Width = New-Object System.Windows.Controls.DataGridLength(1, 'Star') }
        $t.TGrid.Columns.Add($col)
    }
    Enable-GridWrap $t.TGrid
    $apply = { $t = $script:tbl; $f = $t.TFilter.Text
        $v = @($t.All | Where-Object { $row = $_; -not $f -or ((@($t.Cols | ForEach-Object { [string]$row.$_ })) -join ' ') -like "*$f*" })
        $t.TGrid.ItemsSource = $v; $t.TCount.Text = "$($v.Count) von $($t.All.Count)" }
    $t.Apply = $apply
    & $apply
    $t.TFilter.Add_TextChanged({ & $script:tbl.Apply })
    $t.TExport.Add_Click({ try {
        $dlg = New-Object Microsoft.Win32.SaveFileDialog; $dlg.Filter = 'CSV (*.csv)|*.csv'; $dlg.FileName = 'Export.csv'
        if ($dlg.ShowDialog()) { @($script:tbl.TGrid.ItemsSource) | Select-Object $script:tbl.Cols | Export-Csv -Path $dlg.FileName -Delimiter ';' -NoTypeInformation -Encoding UTF8; Add-Log "Exportiert: $($dlg.FileName)" }
    } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
    [void]$t.Window.ShowDialog()
}
$ui.MnuSwInventory.Add_Click({ try {
    $cfg = Get-Config
    $dir = Join-Path $(if ($cfg.Vulnerability.CachePath) { $cfg.Vulnerability.CachePath } else { Join-Path (Split-Path $cfg.Reporting.OutputPath -Parent) 'Cache' }) 'Systems'
    $rows = @(Get-ChildItem $dir -Filter *.json -ErrorAction SilentlyContinue | ForEach-Object {
        $o = Get-Content $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($s in @($o.Software)) { [pscustomobject]@{ Computer = $o.ComputerName; Name = $s.Name; Version = $s.Version; Publisher = $s.Publisher; InstallDate = $s.InstallDate; Stand = (Format-DUDate $o.Collected) } }
    })
    if (-not $rows) { Add-Log 'Noch kein Inventar erfasst: Computer > "Systemdetails + Inventar der Angehakten erfassen".'; return }
    Show-TableWindow "Software-Inventar ($(@($rows.Computer | Sort-Object -Unique).Count) Computer)" $rows @('Computer', 'Name', 'Version', 'Publisher', 'InstallDate', 'Stand')
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })

# =============================================================================
# Software installieren / deinstallieren
# =============================================================================
function Start-SoftwareInstall([string[]]$Targets, [string[]]$Ids) {
    $Ids = @($Ids | Where-Object { $_ } | ForEach-Object { $_.Trim() } | Sort-Object -Unique)
    if (-not $Ids -or -not $Targets) { return }
    $q = "Auf $($Targets.Count) Computer(n) installieren bzw. aktualisieren?`n`n$($Ids -join "`n")`n`nAls SYSTEM über den Worker, möglichst aus dem Server-Cache. Kein Neustart, keine Windows Updates."
    if ([System.Windows.MessageBox]::Show($q, 'Software installieren', 'YesNo', 'Question') -ne 'Yes') { return }
    if ($state.PS) { [System.Windows.MessageBox]::Show('Es läuft bereits ein Auftrag - bitte warten, bis er fertig ist.', 'WinDomain Toolkit') | Out-Null; return }
    foreach ($c in $clients) { if ($Targets -contains $c.Target) { $c.Status = 'Läuft …'; $c.Info = "installiere $($Ids -join ', ') …" } }
    $state.FillPending = $false
    $p = @{ ComputerName = $Targets; Id = $Ids; ConfigPath = $ui.TxtConfig.Text; PassThru = $true; Confirm = $false }
    if (-not $ui.ChkCache.IsChecked) { $p.NoCache = $true }
    Start-Background -Command 'Install-DUSoftware' -Params $p -Label "Installiere $($Ids -join ', ') auf $($Targets.Count) Computern …" -OnDone $onUpdateDone -Total $Targets.Count
}
function Start-SoftwareUninstall([string[]]$Targets, [string[]]$Names, [string[]]$Display) {
    if (-not $Names -or -not $Targets) { return }
    if (-not $Display) { $Display = $Names }
    $q = "Auf $($Targets.Count) Computer(n) deinstallieren?`n$((@($Targets | ForEach-Object { ($_ -split '\.')[0] }) | Select-Object -First 10) -join ', ')`n`n$($Display -join "`n")`n`nStill als SYSTEM (winget, MSI oder Deinstallationsbefehl). Kein Neustart."
    if ([System.Windows.MessageBox]::Show($q, 'Software deinstallieren', 'YesNo', 'Warning') -ne 'Yes') { return }
    $p = @{ ComputerName = $Targets; Name = $Names; ConfigPath = $ui.TxtConfig.Text; Confirm = $false }
    $done = { param($out)
        $ok = @($out | Where-Object Result -eq 'Succeeded').Count; $bad = @($out | Where-Object { $_.Result -and $_.Result -ne 'Succeeded' })
        Add-Log "Deinstallation: $ok erfolgreich, $($bad.Count) nicht$(if (@($out | Where-Object RebootRequired).Count) { ', Neustart nötig auf: ' + ((@($out | Where-Object RebootRequired | ForEach-Object ComputerName) | Sort-Object -Unique) -join ', ') })"
        if ($script:detail -and $script:detail.Window -and $script:detail.Window.IsVisible) { Start-DetailRefresh }
    }
    if ($state.PS) { Start-Detached -Command 'Uninstall-DUSoftware' -Params $p -OnDone $done -Label "Deinstalliere $($Display -join ', ') …" }
    else { Start-Background -Command 'Uninstall-DUSoftware' -Params $p -OnDone $done -Label "Deinstalliere $($Display -join ', ') auf $($Targets.Count) Computern …" }
}

$swInstallXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="Software installieren" Height="600" Width="900" WindowStartupLocation="CenterOwner" FontFamily="Segoe UI" FontSize="13" Background="#F3F5F8">
  <DockPanel Margin="10">
    <TextBlock Name="ITargets" DockPanel.Dock="Top" TextWrapping="Wrap" Margin="0,0,0,6" FontWeight="SemiBold"/>
    <DockPanel DockPanel.Dock="Top" Margin="0,0,0,6">
      <Button Name="ISearch" DockPanel.Dock="Right" Content="Im winget-Katalog suchen" Padding="10,3" Margin="6,0,0,0" IsDefault="True"/>
      <TextBlock Text="Suche:" VerticalAlignment="Center" Margin="0,0,6,0"/>
      <TextBox Name="IQuery" Padding="3"/>
    </DockPanel>
    <StackPanel DockPanel.Dock="Bottom" Margin="0,8,0,0">
      <TextBlock Text="Zusätzlich winget-IDs direkt eintragen (Komma getrennt), z. B. 7zip.7zip, Mozilla.Firefox, Notepad++.Notepad++:" TextWrapping="Wrap"/>
      <TextBox Name="IIds" Padding="3" Margin="0,4,0,8"/>
      <WrapPanel Orientation="Horizontal" HorizontalAlignment="Right">
        <TextBlock Name="IState" VerticalAlignment="Center" Margin="0,0,12,0" Foreground="#2B579A"/>
        <Button Name="IGo" Content="Markierte + eingetragene installieren" Padding="12,4" Margin="0,0,6,4" Background="#2B579A" Foreground="White" FontWeight="SemiBold"/>
        <Button Name="IClose" Content="Schließen" Padding="12,4" IsCancel="True"/>
      </WrapPanel>
    </StackPanel>
    <DataGrid Name="IGrid" AutoGenerateColumns="False" IsReadOnly="True" Background="White" RowHeaderWidth="0" SelectionMode="Extended">
      <DataGrid.Columns>
        <DataGridTextColumn Header="Name" Binding="{Binding Name}" Width="*"/>
        <DataGridTextColumn Header="winget-Id" Binding="{Binding Id}" Width="300"/>
        <DataGridTextColumn Header="Version" Binding="{Binding Version}" Width="120"/>
      </DataGrid.Columns>
    </DataGrid>
  </DockPanel>
</Window>
'@
function Show-SoftwareInstall([string[]]$Targets) {
    if (-not $Targets) { return }
    $script:swi = New-DUWindow $swInstallXaml
    $w = $script:swi; $w.Targets = $Targets
    $w.ITargets.Text = "Ziel: $($Targets.Count) Computer - $((@($Targets | ForEach-Object { ($_ -split '\.')[0] }) | Select-Object -First 15) -join ', ')"
    $w.ISearch.Add_Click({
        $w = $script:swi; $q = $w.IQuery.Text.Trim(); if (-not $q) { return }
        $w.IState.Text = "suche '$q' …"; $w.ISearch.IsEnabled = $false
        Start-Detached -Command 'Find-DUSoftware' -Params @{ Query = $q } -OnDone { param($out)
            $w = $script:swi; if (-not $w.Window.IsVisible) { return }
            $w.ISearch.IsEnabled = $true
            $w.IGrid.ItemsSource = @($out | Where-Object { $_.Id })
            $w.IState.Text = "$(@($out | Where-Object { $_.Id }).Count) Treffer - markieren (Strg/Umschalt für mehrere)"
        }
    })
    $w.IGo.Add_Click({ try {
        $w = $script:swi
        $ids = @(@($w.IGrid.SelectedItems | ForEach-Object Id) + @($w.IIds.Text -split '[,;\s]+') | Where-Object { $_ })
        if (-not $ids) { $w.IState.Text = 'Bitte Treffer markieren oder IDs eintragen.'; return }
        $w.Window.Close()
        Start-SoftwareInstall $w.Targets $ids
    } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
    $w.IClose.Add_Click({ $script:swi.Window.Close() })
    [void]$w.Window.ShowDialog()
}
$ui.MnuSwInstall.Add_Click({ try { $sel = @(Get-SelectedClients); if (Test-Targets $sel) { Show-SoftwareInstall @($sel.Target) } } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })

$swUninstXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="Software deinstallieren" Height="650" Width="1000" WindowStartupLocation="CenterOwner" FontFamily="Segoe UI" FontSize="13" Background="#F3F5F8">
  <DockPanel Margin="10">
    <TextBlock Name="UTargets" DockPanel.Dock="Top" TextWrapping="Wrap" Margin="0,0,0,4" FontWeight="SemiBold"/>
    <DockPanel DockPanel.Dock="Top" Margin="0,0,0,6">
      <Button Name="UCollect" DockPanel.Dock="Right" Content="Inventar jetzt erfassen" Padding="10,3" Margin="6,0,0,0"/>
      <TextBlock Name="UMissing" DockPanel.Dock="Right" VerticalAlignment="Center" Foreground="#B26A00" Margin="6,0,0,0"/>
      <TextBlock Text="Filter:" VerticalAlignment="Center" Margin="0,0,6,0"/>
      <TextBox Name="UFilter" Padding="3"/>
    </DockPanel>
    <StackPanel DockPanel.Dock="Bottom" Margin="0,8,0,0">
      <TextBlock Text="Oder direkt eintragen (Komma getrennt): winget-Id, MSI-ProductCode {…} oder exakter Programmname:" TextWrapping="Wrap"/>
      <TextBox Name="UNames" Padding="3" Margin="0,4,0,8"/>
      <WrapPanel Orientation="Horizontal" HorizontalAlignment="Right">
        <Button Name="UGo" Content="Markierte + eingetragene deinstallieren" Padding="12,4" Margin="0,0,6,4" Background="#B71C1C" Foreground="White" FontWeight="SemiBold"/>
        <Button Name="UClose" Content="Schließen" Padding="12,4" IsCancel="True"/>
      </WrapPanel>
    </StackPanel>
    <DataGrid Name="UGrid" AutoGenerateColumns="False" IsReadOnly="True" Background="White" RowHeaderWidth="0" SelectionMode="Extended">
      <DataGrid.Columns>
        <DataGridTextColumn Header="Programm" Binding="{Binding Name}" Width="*"/>
        <DataGridTextColumn Header="Version(en)" Binding="{Binding Versions}" Width="140"/>
        <DataGridTextColumn Header="Hersteller" Binding="{Binding Publisher}" Width="170"/>
        <DataGridTextColumn Header="Anzahl" Binding="{Binding Count}" Width="60"/>
        <DataGridTextColumn Header="installiert auf" Binding="{Binding Computers}" Width="230"/>
      </DataGrid.Columns>
    </DataGrid>
  </DockPanel>
</Window>
'@
function Update-UninstallList {
    $w = $script:swu
    $cfg = Get-Config
    $dir = Join-Path $(if ($cfg.Vulnerability.CachePath) { $cfg.Vulnerability.CachePath } else { Join-Path (Split-Path $cfg.Reporting.OutputPath -Parent) 'Cache' }) 'Systems'
    $items = @(); $missing = @()
    foreach ($t in $w.Targets) {
        $short = ($t -split '\.')[0].ToUpper()
        $f = Join-Path $dir "$short.json"
        if (-not (Test-Path $f)) { $missing += $short; continue }
        $o = Get-Content $f -Raw -Encoding UTF8 | ConvertFrom-Json
        if (-not @($o.Software).Count) { $missing += $short; continue }
        foreach ($s in @($o.Software)) { $items += [pscustomobject]@{ PC = $short; Name = $s.Name; Version = $s.Version; Publisher = $s.Publisher; Key = $s.Key; Msi = $s.Msi } }
    }
    $w.All = @($items | Group-Object Name | Sort-Object Name | ForEach-Object {
        $g = $_.Group
        $keys = @($g | Where-Object { $_.Msi -eq $true -or $_.Msi -eq 'True' } | ForEach-Object Key | Sort-Object -Unique)
        [pscustomobject]@{ Name = $_.Name; Versions = (@($g.Version | Sort-Object -Unique) -join ', '); Publisher = $g[0].Publisher; Count = @($g.PC | Sort-Object -Unique).Count
                           Computers = (@($g.PC | Sort-Object -Unique) -join ', '); Uninstall = $(if ($keys.Count -eq 1 -and @($g | Where-Object { $_.Key -ne $keys[0] }).Count -eq 0) { $keys[0] } else { $_.Name }) }
    })
    $w.UMissing.Text = if ($missing) { "ohne Inventar: $($missing -join ', ')" } else { '' }
    Set-UninstallFilter
}
function Set-UninstallFilter { $w = $script:swu; $f = $w.UFilter.Text; $w.UGrid.ItemsSource = @($w.All | Where-Object { -not $f -or "$($_.Name) $($_.Publisher) $($_.Computers)" -like "*$f*" }) }
function Show-SoftwareUninstall([string[]]$Targets) {
    if (-not $Targets) { return }
    $script:swu = New-DUWindow $swUninstXaml
    $w = $script:swu; $w.Targets = $Targets; $w.All = @()
    $w.UTargets.Text = "Ziel: $($Targets.Count) Computer - $((@($Targets | ForEach-Object { ($_ -split '\.')[0] }) | Select-Object -First 15) -join ', ')   (Liste aus dem gespeicherten Inventar)"
    Update-UninstallList
    $w.UFilter.Add_TextChanged({ Set-UninstallFilter })
    $w.UCollect.Add_Click({
        $w = $script:swu; $w.UCollect.IsEnabled = $false; $w.UMissing.Text = 'erfasse Inventar …'
        Start-Detached -Command 'Get-DUSystemInfo' -Params @{ ComputerName = $w.Targets; ConfigPath = $ui.TxtConfig.Text } -Label "Erfasse Inventar von $($w.Targets.Count) Computern …" -OnDone {
            param($out) $w = $script:swu; if ($w.Window.IsVisible) { $w.UCollect.IsEnabled = $true; Update-UninstallList } }
    })
    $w.UGo.Add_Click({ try {
        $w = $script:swu
        $rows = @($w.UGrid.SelectedItems)
        $names = @(@($rows | ForEach-Object Uninstall) + @($w.UNames.Text -split '\s*,\s*') | Where-Object { $_ } | ForEach-Object { $_.Trim() })
        $disp = @(@($rows | ForEach-Object Name) + @($w.UNames.Text -split '\s*,\s*') | Where-Object { $_ } | ForEach-Object { $_.Trim() })
        if (-not $names) { [System.Windows.MessageBox]::Show('Bitte Programme markieren oder eintragen.', 'WinDomain Toolkit') | Out-Null; return }
        # nur dort deinstallieren, wo das Programm laut Inventar ist (manuelle Einträge: alle Ziele)
        $targets = if ($rows -and -not $w.UNames.Text.Trim()) {
            $pcs = @($rows | ForEach-Object { $_.Computers -split ',\s*' } | Sort-Object -Unique)
            @($w.Targets | Where-Object { $pcs -contains ($_ -split '\.')[0].ToUpper() })
        } else { $w.Targets }
        $w.Window.Close()
        Start-SoftwareUninstall $targets $names $disp
    } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
    $w.UClose.Add_Click({ $script:swu.Window.Close() })
    [void]$w.Window.ShowDialog()
}
$ui.MnuSwUninstall.Add_Click({ try { $sel = @(Get-SelectedClients); if (Test-Targets $sel) { Show-SoftwareUninstall @($sel.Target) } } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })

# =============================================================================
# MAC-Tabelle
# =============================================================================
$macXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="MAC-Tabelle (Aufwecken / Neustart)" Height="620" Width="1050" WindowStartupLocation="CenterOwner" FontFamily="Segoe UI" FontSize="13" Background="#F3F5F8">
  <DockPanel Margin="10">
    <TextBlock DockPanel.Dock="Top" Margin="0,0,0,4">DHCP-Einlesen braucht die DHCP-Verwaltungstools: <Hyperlink Name="MRsat">RSAT-Tools auf diesem Rechner installieren</Hyperlink></TextBlock>
    <TextBlock DockPanel.Dock="Top" TextWrapping="Wrap" Margin="0,0,0,6" Text="Quelle: Scan/Systemdetails (automatisch), DHCP, Manuell. Manuelle Einträge werden nie automatisch überschrieben. Direkt in der Tabelle bearbeiten, neue Zeile unten eintragen, dann Speichern. Für Wake-on-LAN genügt die MAC; IP + Präfix ergeben zusätzlich den gerichteten Broadcast ins Subnetz."/>
    <DockPanel DockPanel.Dock="Top" Margin="0,0,0,6">
      <TextBlock Text="Filter:" VerticalAlignment="Center" Margin="0,0,6,0"/>
      <TextBox Name="MFilter" Width="220" Padding="3" HorizontalAlignment="Left"/>
      <TextBlock Name="MCount" VerticalAlignment="Center" Margin="12,0,0,0"/>
    </DockPanel>
    <WrapPanel DockPanel.Dock="Bottom" Margin="0,8,0,0">
      <Button Name="MSave" Content="Speichern" Padding="12,4" Margin="0,0,6,0" Background="#2B579A" Foreground="White" FontWeight="SemiBold"/>
      <Button Name="MDelete" Content="Markierte Zeilen löschen" Padding="10,4" Margin="0,0,6,0"/>
      <Button Name="MWake" Content="Angehakte aufwecken" Padding="10,4" Margin="0,0,16,0"/>
      <Button Name="MDhcp" Content="Vom DHCP-Server einlesen …" Padding="10,4" Margin="0,0,6,0"/>
      <Button Name="MCollect" Content="Von Angehakten abfragen (WinRM)" Padding="10,4" Margin="0,0,6,0"/>
      <Button Name="MArp" Content="Per Netzwerk (ARP)" Padding="10,4" Margin="0,0,16,0" ToolTip="Ohne WinRM und ohne DHCP-Modul: DNS-Name auflösen, anpingen, MAC aus der ARP-Tabelle dieses Servers (nur eingeschaltete Rechner im selben Subnetz)"/>
      <Button Name="MImport" Content="CSV importieren …" Padding="10,4" Margin="0,0,6,0"/>
      <Button Name="MExport" Content="CSV exportieren …" Padding="10,4" Margin="0,0,16,0"/>
      <Button Name="MClose" Content="Schließen" Padding="12,4" IsCancel="True"/>
    </WrapPanel>
    <DataGrid Name="MGrid" AutoGenerateColumns="False" CanUserAddRows="True" CanUserDeleteRows="True" Background="White" RowHeaderWidth="0" SelectionMode="Extended">
      <DataGrid.Columns>
        <DataGridCheckBoxColumn Header="✓" Binding="{Binding Selected, Mode=TwoWay, UpdateSourceTrigger=PropertyChanged}" Width="32"/>
        <DataGridTextColumn Header="Computer" Binding="{Binding ComputerName}" Width="150"/>
        <DataGridTextColumn Header="MAC-Adresse" Binding="{Binding Mac}" Width="150"/>
        <DataGridTextColumn Header="IP" Binding="{Binding IP}" Width="130"/>
        <DataGridTextColumn Header="Präfix" Binding="{Binding Prefix}" Width="55"/>
        <DataGridTextColumn Header="Quelle" Binding="{Binding Source}" Width="80" IsReadOnly="True"/>
        <DataGridTextColumn Header="Stand" Binding="{Binding Updated}" Width="130" IsReadOnly="True"/>
        <DataGridTextColumn Header="Notiz" Binding="{Binding Note}" Width="*"/>
      </DataGrid.Columns>
    </DataGrid>
  </DockPanel>
</Window>
'@
function Update-MacGrid {
    $m = $script:mac
    $m.Rows.Clear()
    foreach ($r in @(Get-DUMacTable -ConfigPath $ui.TxtConfig.Text)) {
        $x = New-Object DUGui34.MacRow
        $x.ComputerName = $r.ComputerName; $x.Mac = $r.Mac; $x.IP = $r.IP; $x.Prefix = [int]$r.Prefix; $x.Source = $r.Source; $x.Updated = $r.Updated; $x.Note = $r.Note
        $m.Rows.Add($x)
    }
    Set-MacFilter
}
function Set-MacFilter {
    $m = $script:mac; $f = $m.MFilter.Text
    $m.View.Filter = if ($f) { [Predicate[object]] { param($i) "$($i.ComputerName) $($i.Mac) $($i.IP) $($i.Note)" -like "*$($script:mac.MFilter.Text)*" } } else { $null }
    $m.MCount.Text = "$($m.Rows.Count) Einträge, $(@($m.Rows | ForEach-Object ComputerName | Sort-Object -Unique).Count) Computer"
}
function Start-MacArp([string[]]$Targets) {
    $script:mac.MArp.IsEnabled = $false
    Start-Detached -Command 'Update-DUMacTableFromNeighbor' -Params @{ ComputerName = $Targets; Config = (Get-Config) } -Label "Ermittle MAC-Adressen von $($Targets.Count) Computern per Netzwerk (ARP) …" -OnDone {
        param($out)
        if (-not $script:mac.Window.IsVisible) { return }
        $script:mac.MArp.IsEnabled = $true; Update-MacGrid
        $r = @($out | Where-Object { $null -ne $_.Found })[0]
        if ($r) { $script:mac.MCount.Text += "   |   ARP: $($r.Found) gefunden$(if (@($r.Missing).Count) { ", $(@($r.Missing).Count) nicht (ausgeschaltet/anderes Subnetz, siehe Protokoll)" })" }
    }
}
function Start-RsatInstall([string[]]$Targets) {
    $q = "RSAT-Verwaltungstools (DHCP, Active Directory, Gruppenrichtlinien, DNS) installieren auf:`n$(@($Targets | ForEach-Object { ($_ -split '\.')[0] }) -join ', ')`n`nWindows Server: Install-WindowsFeature. Windows 11: Add-WindowsCapability (lädt von Windows Update, einige Minuten). Kein Neustart."
    if ([System.Windows.MessageBox]::Show($q, 'RSAT installieren', 'YesNo', 'Question') -ne 'Yes') { return }
    Start-Detached -Command 'Install-DURsatTools' -Params @{ ComputerName = $Targets; Confirm = $false } -Label "Installiere RSAT-Tools auf $($Targets.Count) Rechner(n) …" -OnDone {
        param($out) $bad = @($out | Where-Object { $_.Result -like 'Fehler*' -or $_.Result -like 'fehl*' })
        [System.Windows.MessageBox]::Show($(if ($bad) { "RSAT: $($bad.Count) Fehler (siehe Protokoll)." } else { "RSAT-Tools installiert ($(@($out).Count) Komponenten). DHCP-Einlesen funktioniert jetzt direkt." }), 'RSAT') | Out-Null }
}
$ui.MnuRsatLocal.Add_Click({ try { Start-RsatInstall @($env:COMPUTERNAME) } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })

$ui.MnuForeign.Add_Click({ try {
    $pre = @(Get-SelectedClients | ForEach-Object Target) -join ', '
    $n = Show-Input "Rechner außerhalb der Domäne bzw. per IP (Name oder IP, mehrere mit Komma).`n`nVorher am Rechner Tools\Rechner-Einrichten.cmd ausführen.`nDanach fragt Windows nach einem LOKALEN Administrator des Rechners (z. B. RECHNER\Administrator).`nTrustedHosts wird ergänzt, die Zugangsdaten werden verschlüsselt gespeichert und getestet." 'Rechner zulassen' $pre
    if (-not $n) { return }
    $names = @($n -split '\s*,\s*' | Where-Object { $_ })
    $cred = Get-Credential -Message "Lokaler Administrator für $($names -join ', ')"
    if (-not $cred) { return }
    Start-Detached -Command 'Set-DUComputerCredential' -Params @{ ComputerName = $names; Credential = $cred } -Label "Lasse Rechner zu: $($names -join ', ') …" -OnDone {
        param($out) foreach ($o in @($out)) { if ($o.ComputerName) { Add-Log "$($o.ComputerName) : Zugangsdaten $($o.User) - Test: $($o.Test)" } } }
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuForeignList.Add_Click({ try {
    $rows = @(Get-DUComputerCredential)
    if (-not $rows) { [System.Windows.MessageBox]::Show('Keine Zugangsdaten gespeichert.', 'WinDomain Toolkit') | Out-Null; return }
    $th = try { (Get-Item WSMan:\localhost\Client\TrustedHosts).Value } catch { '?' }
    $n = Show-Input "Gespeichert für:`n$(($rows | ForEach-Object { "$($_.ComputerName)  ($($_.User), $($_.Saved))" }) -join "`n")`n`nTrustedHosts: $th`n`nZum Entfernen Rechner eintragen (mehrere mit Komma), sonst Abbrechen:" 'Gespeicherte Zugangsdaten' ''
    if (-not $n) { return }
    $names = @($n -split '\s*,\s*' | Where-Object { $_ })
    if ([System.Windows.MessageBox]::Show("Zugangsdaten entfernen für: $($names -join ', ')?", 'WinDomain Toolkit', 'YesNo', 'Warning', 'No') -ne 'Yes') { return }
    Remove-DUComputerCredential -ComputerName $names
    Add-Log "Zugangsdaten entfernt: $($names -join ', ')"
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuSetupFolder.Add_Click({ try { Start-Process explorer.exe -ArgumentList "`"$(Join-Path $scriptDir 'Tools')`"" } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuRsatRemote.Add_Click({ try { $sel = @(Get-SelectedClients); if (Test-Targets $sel) { Start-RsatInstall @($sel.Target) } } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
function Show-MacTable {
    $script:mac = New-DUWindow $macXaml
    $m = $script:mac
    $m.Rows = New-Object 'System.Collections.ObjectModel.ObservableCollection[DUGui34.MacRow]'
    $m.MGrid.ItemsSource = $m.Rows
    $m.View = [System.Windows.Data.CollectionViewSource]::GetDefaultView($m.Rows)
    Update-MacGrid
    $m.MFilter.Add_TextChanged({ Set-MacFilter })
    $m.MSave.Add_Click({ try {
        $m = $script:mac; $m.MGrid.CommitEdit('Row', $true) | Out-Null
        Save-DUMacTable -Rows @($m.Rows | Where-Object { $_.ComputerName -or $_.Mac }) -Config (Get-Config)
        Update-MacGrid
    } catch { [System.Windows.MessageBox]::Show($_.Exception.Message, 'MAC-Tabelle', 'OK', 'Warning') | Out-Null } })
    $m.MDelete.Add_Click({ $m = $script:mac; foreach ($r in @($m.MGrid.SelectedItems | Where-Object { $_ -is [DUGui34.MacRow] })) { [void]$m.Rows.Remove($r) }; Set-MacFilter })
    $m.MWake.Add_Click({ try {
        $m = $script:mac; $sel = @($m.Rows | Where-Object Selected)
        if (-not $sel) { [System.Windows.MessageBox]::Show('Bitte Zeilen anhaken (Spalte ✓).', 'MAC-Tabelle') | Out-Null; return }
        Start-Detached -Command 'Send-DUWakeOnLan' -Params @{ ComputerName = @($sel.ComputerName | Sort-Object -Unique); ConfigPath = $ui.TxtConfig.Text } -Label "Wecke $(@($sel.ComputerName | Sort-Object -Unique).Count) Computer …"
    } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
    $m.MDhcp.Add_Click({ try {
        $c = Get-Config
        $srv = Show-Input "DHCP-Server (Name oder IP).`n`nOhne RSAT-DHCP-Modul auf diesem Rechner wird direkt auf dem DHCP-Server per WinRM abgefragt." 'DHCP einlesen' $(if ($c.WakeOnLan.DhcpServer) { $c.WakeOnLan.DhcpServer } else { '' })
        if (-not $srv) { return }
        $script:mac.MDhcp.IsEnabled = $false; $script:mac.DhcpServer = $srv.Trim()
        Start-Detached -Command 'Update-DUMacTableFromDhcp' -Params @{ DhcpServer = $srv.Trim(); Config = $c } -Label "Lese DHCP-Leases von $srv …" -OnDone {
            param($out)
            $m = $script:mac; if (-not $m.Window.IsVisible) { return }
            $m.MDhcp.IsEnabled = $true
            $n = @($out | Where-Object { $_ -is [int] })[0]
            if ($null -ne $n) { Add-Log "Tipp: in der Konfiguration WakeOnLan.DhcpServer = '$($m.DhcpServer)' eintragen, dann holt sich Aufwecken fehlende MACs selbst."; Update-MacGrid; return }
            $sel = @(Get-SelectedClients); if (-not $sel) { $sel = @($clients) }
            $q = "DHCP konnte nicht gelesen werden:`n$($script:lastDetachedError)$(if ($sel) { "`n`nStattdessen die MAC-Adressen der $($sel.Count) Computer aus der Liste per Netzwerk (ARP) ermitteln?" })"
            if ($sel -and [System.Windows.MessageBox]::Show($q, 'DHCP', 'YesNo', 'Warning') -eq 'Yes') { Start-MacArp @($sel.Target) }
            elseif (-not $sel) { [System.Windows.MessageBox]::Show($q, 'DHCP', 'OK', 'Warning') | Out-Null }
        }
    } catch { [System.Windows.MessageBox]::Show($_.Exception.Message, 'DHCP', 'OK', 'Warning') | Out-Null } })
    $m.MArp.Add_Click({ try {
        $sel = @(Get-SelectedClients); if (-not $sel) { $sel = @($clients) }
        if (-not (Test-Targets $sel)) { return }
        Start-MacArp @($sel.Target)
    } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
    $m.MCollect.Add_Click({ try {
        $sel = @(Get-SelectedClients); if (-not (Test-Targets $sel)) { return }
        $script:mac.MCollect.IsEnabled = $false
        Start-Detached -Command 'Get-DUSystemInfo' -Params @{ ComputerName = @($sel.Target); ConfigPath = $ui.TxtConfig.Text; NoSoftware = $true } -Label "Frage MAC-Adressen von $($sel.Count) Computern ab …" -OnDone {
            param($out) if ($script:mac.Window.IsVisible) { $script:mac.MCollect.IsEnabled = $true; Update-MacGrid } }
    } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
    $m.MImport.Add_Click({ try {
        $dlg = New-Object Microsoft.Win32.OpenFileDialog; $dlg.Filter = 'CSV (*.csv)|*.csv|Alle Dateien|*.*'
        if (-not $dlg.ShowDialog()) { return }
        $a = [System.Windows.MessageBox]::Show("Vorhandene Tabelle vorher leeren?`n`nJa = ersetzen, Nein = ergänzen", 'CSV importieren', 'YesNoCancel', 'Question')
        if ($a -eq 'Cancel') { return }
        $r = Import-DUMacTable -Path $dlg.FileName -Replace:($a -eq 'Yes') -Config (Get-Config)
        Add-Log "MAC-Tabelle: $($r.Imported) importiert, $($r.Skipped) übersprungen."
        Update-MacGrid
    } catch { [System.Windows.MessageBox]::Show($_.Exception.Message, 'CSV importieren', 'OK', 'Warning') | Out-Null } })
    $m.MExport.Add_Click({ try {
        $dlg = New-Object Microsoft.Win32.SaveFileDialog; $dlg.Filter = 'CSV (*.csv)|*.csv'; $dlg.FileName = 'MAC-Tabelle.csv'
        if ($dlg.ShowDialog()) { Export-DUMacTable -Path $dlg.FileName -Config (Get-Config) | Out-Null; Add-Log "MAC-Tabelle exportiert: $($dlg.FileName)" }
    } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
    $m.MClose.Add_Click({ $script:mac.Window.Close() })
    $m.MRsat.Add_Click({ Start-RsatInstall @($env:COMPUTERNAME) })
    [void]$m.Window.ShowDialog()
}
$ui.MnuMacTable.Add_Click({ try { Show-MacTable } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })

# Kontextmenü: Detailansicht der Zeile unter der Maus
$miDetail = New-Object System.Windows.Controls.MenuItem; $miDetail.Header = 'Systemdetails anzeigen (markierte Zeile)'; $miDetail.FontWeight = 'SemiBold'
$miDetail.Add_Click({ try { $c = $ui.GridClients.SelectedItem; if ($c) { Show-SystemDetail $c.Target } } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.CtxClients.Items.Insert(0, $miDetail)

# --- Fernzugriff (Rechtsklick): RDP, Computerverwaltung, Dienste, Ereignisanzeige, C$, PowerShell, Ping ---
function Start-DURdpSession([string]$Target) {
    # eigene .rdp-Datei unter AppData statt Default.rdp in "Dokumente" (Überwachter Ordnerzugriff blockiert sonst mstsc.exe)
    try { $f = New-DURdpFile -ComputerName $Target; Start-Process mstsc.exe -ArgumentList "`"$f`"" }
    catch { Add-Log "RDP-Datei nicht angelegt ($($_.Exception.Message)) - starte direkt."; Start-Process mstsc.exe -ArgumentList "/v:$Target" }
}
function Open-DURemote([string]$Target, [string]$Kind) {
    if (-not $Target) { return }
    $short = ($Target -split '\.')[0]
    switch ($Kind) {
        'Rdp'      { Start-DURdpSession $Target }
        'TeamViewer' {
            $window.Cursor = 'Wait'
            try { $tv = @(Get-DUTeamViewerId -ComputerName $Target -ConfigPath $ui.TxtConfig.Text)[0] } finally { $window.Cursor = $null }
            if (-not $tv -or -not $tv.TeamViewerId) {
                $why = if ($tv -and $tv.Error) { "nicht abfragbar ($($tv.Error))" } else { 'nicht installiert bzw. noch ohne TeamViewer-ID' }
                if ([System.Windows.MessageBox]::Show("TeamViewer auf $short $why.`n`nStattdessen Remotedesktop (RDP) öffnen?", 'TeamViewer', 'YesNo', 'Question', 'Yes') -eq 'Yes') { Start-DURdpSession $Target }
                return
            }
            $exe = Get-DUTeamViewerExe
            if ($exe) { Start-Process $exe -ArgumentList '-i', $tv.TeamViewerId; Add-Log "TeamViewer-Sitzung zu $short (ID $($tv.TeamViewerId))" }
            else { [System.Windows.Clipboard]::SetText([string]$tv.TeamViewerId); [System.Windows.MessageBox]::Show("TeamViewer-ID von $short`: $($tv.TeamViewerId) (in die Zwischenablage kopiert).`n`nAuf diesem Rechner ist kein TeamViewer installiert - bitte die ID in Ihrem TeamViewer eingeben.", 'TeamViewer') | Out-Null }
            return
        }
        'CompMgmt' { Start-Process mmc.exe -ArgumentList "compmgmt.msc /computer:\\$Target" }
        'Services' { Start-Process mmc.exe -ArgumentList "services.msc /computer:$Target" }
        'Events'   { Start-Process mmc.exe -ArgumentList "eventvwr.msc /computer:$Target" }
        'Share'    { Start-Process explorer.exe -ArgumentList "\\$Target\C$" }
        'PS'       {
            $cred = try { & (Get-Module DomainUpdate) { param($t) Get-DUStoredCredential -ComputerName $t } $Target } catch { $null }
            $cmd = if ($cred) { "`$host.UI.RawUI.WindowTitle='PowerShell $short'; Enter-PSSession -ComputerName '$Target' -Credential (Get-Credential '$($cred.UserName)')" } else { "`$host.UI.RawUI.WindowTitle='PowerShell $short'; Enter-PSSession -ComputerName '$Target'" }
            Start-Process powershell.exe -ArgumentList '-NoExit', '-NoProfile', '-Command', $cmd
        }
        'Ping'     { Start-Process cmd.exe -ArgumentList "/k title Ping $short & ping -t $Target" }
    }
    Add-Log "Fernzugriff ($Kind): $Target"
}
function New-RemoteMenu([scriptblock]$GetTarget, [string]$Header = 'Fernzugriff') {
    $root = New-Object System.Windows.Controls.MenuItem; $root.Header = $Header
    $items = [ordered]@{ 'Remotedesktop (RDP)' = 'Rdp'; 'TeamViewer-Sitzung' = 'TeamViewer'; 'Computerverwaltung' = 'CompMgmt'; 'Dienste' = 'Services'; 'Ereignisanzeige' = 'Events'
                         'Laufwerk C$ öffnen' = 'Share'; 'PowerShell-Sitzung' = 'PS'; 'Dauer-Ping' = 'Ping' }
    foreach ($k in $items.Keys) {
        $mi = New-Object System.Windows.Controls.MenuItem; $mi.Header = $k
        $mi.Tag = @{ Kind = $items[$k]; Get = $GetTarget }
        $mi.Add_Click({ try { $t = $this.Tag; Open-DURemote ([string](& $t.Get)) $t.Kind } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
        [void]$root.Items.Add($mi)
    }
    $root
}
function New-RemoteContextMenu([scriptblock]$GetTarget) {
    $mi = New-RemoteMenu $GetTarget 'x'; $cm = New-Object System.Windows.Controls.ContextMenu
    foreach ($x in @($mi.Items)) { $mi.Items.Remove($x); [void]$cm.Items.Add($x) }
    $cm
}
$ddCtx.Items.Add((New-RemoteMenu { $it = $ui.GridDd.SelectedItem; if ($it -and ($it.PSObject.Properties.Name -contains 'IP')) { if ($it.Name) { [string]$it.Name } else { [string]$it.IP } } } 'Fernzugriff (RDP, C$, PowerShell …)')) | Out-Null
$ui.CtxClients.Items.Insert(1, (New-RemoteMenu { $c = $ui.GridClients.SelectedItem; if ($c) { $c.Target } } 'Fernzugriff (markierte Zeile)'))

# --- Sicherheitsampel, Lizenzen, Ereignisse, zeitgesteuerte Doku ---
$secCols = @('Computer', 'Ampel', 'Gruende', 'BitLocker', 'Virenschutz', 'Echtzeitschutz', 'SignaturAlterTage', 'Firewall', 'SecureBoot', 'TPM', 'LokaleAdmins', 'KennwortLaeuftNieAb', 'OffeneUpdates', 'LetzterHotfix',
             'WindowsAktivierung', 'Office', 'Hersteller', 'Modell', 'Seriennummer', 'Garantie', 'Systemfehler', 'Bluescreens', 'UnerwartetAus', 'FehlAnmeldungen', 'Stand')
function Show-SecurityTable([object[]]$Rows) {
    $rows = @($Rows | Where-Object { $_ -and $_.Computer } | Sort-Object @{ e = { @{ Rot = 0; Gelb = 1 }[[string]$_.Ampel] } }, Computer)
    if (-not $rows) { [System.Windows.MessageBox]::Show("Keine Systemdetails gespeichert.`n`nErst 'Systemdetails + Inventar der Angehakten erfassen' oder 'Sicherheitsampel der Angehakten neu erfassen'.", 'WinDomain Toolkit') | Out-Null; return }
    Add-Log "Sicherheitsampel: Rot $(@($rows | Where-Object Ampel -eq 'Rot').Count), Gelb $(@($rows | Where-Object Ampel -eq 'Gelb').Count), Grün $(@($rows | Where-Object Ampel -eq 'Grün').Count)"
    Show-TableWindow 'Sicherheitsampel, Lizenzen und Ereignisse' $rows $secCols
}
$ui.MnuSecurity.Add_Click({ try { Show-SecurityTable @(Get-DUSecurityStatus -All -ConfigPath $ui.TxtConfig.Text) } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuSecRefresh.Add_Click({ try {
    $sel = @(Get-SelectedClients); if (-not (Test-Targets $sel)) { return }
    Start-Detached -Command 'Get-DUSecurityStatus' -Params @{ ComputerName = @($sel.Target); Refresh = $true; ConfigPath = $ui.TxtConfig.Text } -Label "Erfasse Sicherheit/Lizenzen/Ereignisse von $($sel.Count) Rechner(n) …" -OnDone { param($out) Show-SecurityTable @($out) }
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuSecExport.Add_Click({ try {
    Start-Detached -Command 'Export-DUSecurityReport' -Params @{ All = $true; Format = @('Html', 'Pdf', 'Csv'); ConfigPath = $ui.TxtConfig.Text } -Label 'Erstelle Sicherheitsbericht …' -OnDone {
        param($out) $f = @($out | Where-Object { $_.FullName })[0]; if ($f) { $h = Join-Path $f.FullName 'Sicherheit.html'; if (Test-Path $h) { Start-Process $h } else { Start-Process explorer.exe -ArgumentList "`"$($f.FullName)`"" } } }
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuOui.Add_Click({ try { Start-Detached -Command 'Update-DUOuiList' -Params @{ ConfigPath = $ui.TxtConfig.Text } -Label 'Lade MAC-Herstellerliste (IEEE) …' } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuDocSchedule.Add_Click({ try {
    $cfg = Get-Config; $dc = $cfg.Documentation
    $task = try { Get-ScheduledTask -TaskName 'DomainUpdate-Dokumentation' -TaskPath '\DomainUpdate\' -ErrorAction Stop } catch { $null }
    if ($task) {
        $a = [System.Windows.MessageBox]::Show("Die zeitgesteuerte Dokumentation ist eingerichtet.`n`nJa = neu einrichten`nNein = entfernen`nAbbrechen = nichts ändern", 'Dokumentation zeitgesteuert', 'YesNoCancel', 'Question', 'Cancel')
        if ($a -eq 'Cancel') { return }
        if ($a -eq 'No') { Unregister-DUDocSchedule; return }
    }
    $day = Show-Input "An welchem Tag im Monat soll die Dokumentation erstellt und verschickt werden? (1-28)" 'Dokumentation zeitgesteuert' "$(if ($dc.Day) { $dc.Day } else { 1 })"
    if (-not $day) { return }
    $time = Show-Input 'Uhrzeit (HH:mm):' 'Dokumentation zeitgesteuert' "$(if ($dc.Time) { $dc.Time } else { '06:00' })"
    if (-not $time) { return }
    $mail = Show-Input "Empfänger (mehrere mit Komma). Leer = Reporting.MailTo aus der Konfiguration.`nMailserver: $(if ($cfg.Reporting.SmtpServer) { $cfg.Reporting.SmtpServer } else { 'NICHT konfiguriert (Reporting.SmtpServer)' })" 'Dokumentation zeitgesteuert' (@($dc.MailTo) -join ', ')
    $g = Show-Input "Unter welchem Konto soll die Dokumentation laufen?`n`ngMSA-Konto eintragen (z. B. CONTOSO\gmsa-update`$), oder leer lassen und OK: dann wird nach Benutzer und Kennwort gefragt (Konto mit Adminrechten auf den Rechnern)." 'Dokumentation zeitgesteuert' ''
    $p = @{ DayOfMonth = [int]$day; Time = $time.Trim(); ConfigPath = $ui.TxtConfig.Text }
    if ($dc.Formats) { $p.Format = @($dc.Formats) }
    if ($dc.NetworkScan -eq $false) { $p.NoNetworkScan = $true }
    if ($mail) { $p.MailTo = @($mail -split '\s*,\s*' | Where-Object { $_ }) }
    if ($g) { $p.GmsaAccount = $g.Trim() } else { $cred = Get-Credential -Message 'Konto für die automatische Dokumentation (Adminrechte auf den Rechnern)'; if (-not $cred) { return }; $p.Credential = $cred }
    if ([System.Windows.MessageBox]::Show("Dokumentation monatlich am $day. um $time erstellen$(if ($p.MailTo) { " und an $($p.MailTo -join ', ') senden" } else { ' und an Reporting.MailTo senden' })?", 'Dokumentation zeitgesteuert', 'YesNo', 'Question', 'No') -ne 'Yes') { return }
    Start-Detached -Command 'Register-DUDocSchedule' -Params $p -Label 'Richte zeitgesteuerte Dokumentation ein …'
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })


# =============================================================================
# Richtlinien (v3.7): GPOs, Kennwortrichtlinie, Laufwerke - Tabellenfenster mit Aktionsknöpfen
# Jede ändernde Aktion: Vorschau + Rückfrage (Standard Nein), Sicherung macht das Modul.
# =============================================================================
function Get-StatusGlyph([string]$Value) {
    switch -Regex ($Value) {
        '^(Rot|Kritisch|Fehler)$'     { return @{ Icon = [string][char]0xEA39; Color = '#C62828' } }
        '^(Gelb|Warnung)$'            { return @{ Icon = [string][char]0xE7BA; Color = '#E65100' } }
        '^(Grün|OK|Ok)$'              { return @{ Icon = [string][char]0xE73E; Color = '#2E7D32' } }
        '^(Info|Hinweis)$'            { return @{ Icon = [string][char]0xE946; Color = '#1565C0' } }
        default                       { return @{ Icon = ''; Color = '#666' } }
    }
}
function Set-DetailText($Tb, [string]$Text) {
    # Text mit klickbaren Links in einen TextBlock (Detailbereich)
    $Tb.Inlines.Clear()
    $pos = 0
    foreach ($m in [regex]::Matches($Text, $script:GridLinkRx)) {
        if ($m.Index -gt $pos) { $Tb.Inlines.Add((New-Object System.Windows.Documents.Run($Text.Substring($pos, $m.Index - $pos)))) }
        $u = $m.Value.TrimEnd([char[]]'.,;)')
        $h = New-Object System.Windows.Documents.Hyperlink((New-Object System.Windows.Documents.Run($u))); $h.Tag = $u; $h.ToolTip = 'Link öffnen'
        $h.Add_Click({ try { Start-Process $this.Tag } catch { Add-Log "Link: $($_.Exception.Message)" } })
        $Tb.Inlines.Add($h)
        $pos = $m.Index + $u.Length
    }
    if ($pos -lt $Text.Length) { $Tb.Inlines.Add((New-Object System.Windows.Documents.Run($Text.Substring($pos)))) }
}
function Show-ActionGrid([string]$Title, [scriptblock]$Load, [string[]]$Columns, [object[]]$Buttons, [string]$Hint, [scriptblock]$Detail) {
    $x = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="T" Height="680" Width="1200" WindowStartupLocation="CenterOwner" FontFamily="Segoe UI" FontSize="13">
  <DockPanel Margin="8">
    <WrapPanel Name="AButtons" DockPanel.Dock="Top" Margin="0,0,0,6"/>
    <TextBlock Name="AHint" DockPanel.Dock="Top" TextWrapping="Wrap" Foreground="#555" Margin="0,0,0,6"/>
    <DockPanel DockPanel.Dock="Top" Margin="0,0,0,6">
      <Button Name="AExport" DockPanel.Dock="Right" Content="Als CSV speichern …" Padding="10,3" Margin="6,0,0,0"/>
      <Button Name="AReload" DockPanel.Dock="Right" Content="Neu laden" Padding="10,3" Margin="6,0,0,0"/>
      <TextBlock Name="ACount" DockPanel.Dock="Right" VerticalAlignment="Center" Margin="10,0,0,0"/>
      <TextBlock Text="Filter:" VerticalAlignment="Center" Margin="0,0,6,0"/>
      <TextBox Name="AFilter" Padding="3"/>
    </DockPanel>
    <Border Name="ADetailBox" DockPanel.Dock="Bottom" BorderBrush="#C8D3DF" BorderThickness="1" Background="#F7F9FC" Padding="8,6" Margin="0,6,0,0">
      <ScrollViewer MaxHeight="170" VerticalScrollBarVisibility="Auto"><TextBlock Name="ADetail" TextWrapping="Wrap" Foreground="#222"/></ScrollViewer>
    </Border>
    <DataGrid Name="AGrid" AutoGenerateColumns="False" IsReadOnly="True" Background="White" RowHeaderWidth="0" AlternatingRowBackground="#F8FAFC" SelectionMode="Extended"/>
  </DockPanel>
</Window>
'@
    $c = New-DUWindow $x
    $c.Window.Title = $Title; $c.Cols = $Columns; $c.Load = $Load; $c.All = @(); $c.AHint.Text = $Hint
    if (-not $Hint) { $c.AHint.Visibility = 'Collapsed' }
    $c.Detail = $Detail
    if ($Detail) {
        $c.ADetail.Text = 'Zeile anklicken: Erläuterung und Herstellerlink erscheinen hier.'
        $c.AGrid.Tag = $c
        $c.AGrid.Add_SelectionChanged({ $c = $this.Tag; try { $it = $c.AGrid.SelectedItem; if ($it) { Set-DetailText $c.ADetail ([string](& $c.Detail $it)) } } catch { $c.ADetail.Text = "Details: $($_.Exception.Message)" } })
    } else { $c.ADetailBox.Visibility = 'Collapsed' }
    $c.IconCol = $null
    foreach ($col in $Columns) {
        $h = ($col -split '=', 2)
        if ($h[0].StartsWith('@')) {
            # Statusspalte als Symbol (Rot/Kritisch, Gelb/Warnung, Grün/OK, Info/Hinweis) + Text
            $c.IconCol = $h[0].Substring(1)
            $dc = New-Object System.Windows.Controls.DataGridTemplateColumn; $dc.Header = $h[-1]; $dc.SortMemberPath = $c.IconCol
            $dc.CellTemplate = [Windows.Markup.XamlReader]::Parse("<DataTemplate xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'><StackPanel Orientation='Horizontal'><TextBlock Text='{Binding _Icon}' Foreground='{Binding _IconColor}' FontFamily='Segoe Fluent Icons, Segoe MDL2 Assets' FontSize='15' Margin='2,1,6,0' VerticalAlignment='Center'/><TextBlock Text='{Binding $($c.IconCol)}' VerticalAlignment='Center'/></StackPanel></DataTemplate>")
            $c.AGrid.Columns.Add($dc); continue
        }
        $dc = New-Object System.Windows.Controls.DataGridTextColumn
        $dc.Header = $h[-1]; $dc.Binding = New-Object System.Windows.Data.Binding $h[0]
        if ($h[0] -in 'Name', 'Path', 'Hinweis', 'Reason', 'LinkedTo', 'Filters', 'Wert') { $dc.Width = New-Object System.Windows.Controls.DataGridLength(1, 'Star') }
        $c.AGrid.Columns.Add($dc)
    }
    Enable-GridWrap $c.AGrid
    $c.Cols = @($Columns | ForEach-Object { ($_ -split '=', 2)[0].TrimStart('@') })
    $c.Apply = { param($c) $f = $c.AFilter.Text
        $v = @($c.All | Where-Object { $row = $_; -not $f -or ((@($c.Cols | ForEach-Object { [string]$row.$_ })) -join ' ') -like "*$f*" })
        $c.AGrid.ItemsSource = $v; $c.ACount.Text = "$($v.Count) von $(@($c.All).Count)" }
    $c.Reload = { param($c) $c.Window.Cursor = 'Wait'; try { $c.All = @(& $c.Load) } catch { Add-Log "FEHLER beim Laden ($($c.Window.Title)): $(Get-ErrText $_)"; $c.All = @() } finally { $c.Window.Cursor = $null }
        if ($c.IconCol) { foreach ($r in $c.All) { $st = Get-StatusGlyph ([string]$r.($c.IconCol)); $r | Add-Member -NotePropertyName _Icon -NotePropertyValue $st.Icon -Force; $r | Add-Member -NotePropertyName _IconColor -NotePropertyValue $st.Color -Force } }
        & $c.Apply $c }
    # Aktionen: Knöpfe oben UND Kontextmenü (rechte Maustaste) mit Symbolen
    $c.Run = { param($t)
        $c = $t.Ctx
        try {
            $sel = @($c.AGrid.SelectedItems)
            if ($t.NeedSel -and -not $sel) { [System.Windows.MessageBox]::Show('Bitte zuerst eine Zeile markieren.', 'WinDomain Toolkit') | Out-Null; return }
            if ($t.When -and -not (& $t.When $sel)) { return }
            $r = & $t.Act $sel $c
            if ($r -eq 'reload') { & $c.Reload $c }
        } catch { Add-Log "FEHLER: $(Get-ErrText $_)"; [System.Windows.MessageBox]::Show($_.Exception.Message, 'WinDomain Toolkit', 'OK', 'Error') | Out-Null } }
    $cm = New-Object System.Windows.Controls.ContextMenu; $c.MenuItems = @(); $c.Default = $null
    foreach ($b in @($Buttons)) {
        $ic = if ($b.Icon) { [int]$b.Icon } elseif ($b.Danger) { 0xE7BA } else { 0 }
        $col = if ($b.Danger) { '#E65100' } elseif ($b.IconColor) { $b.IconColor } else { '#2B579A' }
        $tag = @{ Ctx = $c; Act = $b.Act; NeedSel = [bool]$b.NeedSel; When = $b.When }
        $btn = New-Object System.Windows.Controls.Button; $btn.Padding = '10,3'; $btn.Margin = '0,0,6,4'
        $sp = New-Object System.Windows.Controls.StackPanel; $sp.Orientation = 'Horizontal'
        if ($ic) { [void]$sp.Children.Add((New-MenuGlyph $ic $col 13)); $sp.Children[0].Margin = '0,0,6,0' }
        $tb = New-Object System.Windows.Controls.TextBlock; $tb.Text = $b.Label; [void]$sp.Children.Add($tb)
        $btn.Content = $sp; $btn.Tag = @{ Ctx = $c; Act = $b.Act; NeedSel = [bool]$b.NeedSel; When = $null }
        $btn.Add_Click({ & $this.Tag.Ctx.Run $this.Tag })
        [void]$c.AButtons.Children.Add($btn)
        if ($b.NoMenu) { continue }
        $mi = New-Object System.Windows.Controls.MenuItem; $mi.Header = $b.Label; $mi.Tag = $tag
        if ($ic) { $mi.Icon = (New-MenuGlyph $ic $col 14) }
        if ($b.Default) { $mi.FontWeight = 'SemiBold'; $c.Default = $tag }
        $mi.Add_Click({ & $this.Tag.Ctx.Run $this.Tag })
        [void]$cm.Items.Add($mi); $c.MenuItems += $mi
    }
    if ($c.MenuItems) {
        $c.AGrid.ContextMenu = $cm; $cm.Tag = $c
        $cm.Add_Opened({ $c = $this.Tag; $sel = @($c.AGrid.SelectedItems)
            foreach ($mi in $c.MenuItems) { $t = $mi.Tag; $mi.IsEnabled = (-not $t.NeedSel -or $sel.Count) -and (-not $t.When -or [bool](& $t.When $sel)) } })
        # Rechtsklick markiert die Zeile unter der Maus
        $c.AGrid.Add_PreviewMouseRightButtonDown({ param($sender, $e)
            $o = $e.OriginalSource
            while ($o -and -not ($o -is [System.Windows.Controls.DataGridRow])) { $o = [System.Windows.Media.VisualTreeHelper]::GetParent($o) }
            if ($o -and -not $o.IsSelected) { $sender.SelectedItems.Clear(); $o.IsSelected = $true } })
    }
    if ($c.Default) { $c.AGrid.Tag = $c; $c.AGrid.Add_MouseDoubleClick({ $c = $this.Tag; if ($c.AGrid.SelectedItem) { & $c.Run $c.Default } }) }
    $c.AFilter.Tag = $c; $c.AFilter.Add_TextChanged({ & $this.Tag.Apply $this.Tag })
    $c.AReload.Tag = $c; $c.AReload.Add_Click({ & $this.Tag.Reload $this.Tag })
    $c.AExport.Tag = $c; $c.AExport.Add_Click({ try { $c = $this.Tag
        $dlg = New-Object Microsoft.Win32.SaveFileDialog; $dlg.Filter = 'CSV (*.csv)|*.csv'; $dlg.FileName = 'Export.csv'
        if ($dlg.ShowDialog()) { @($c.AGrid.ItemsSource) | Select-Object $c.Cols | Export-Csv -Path $dlg.FileName -Delimiter ';' -NoTypeInformation -Encoding UTF8; Add-Log "Exportiert: $($dlg.FileName)" } } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
    & $c.Reload $c
    [void]$c.Window.ShowDialog()
}
function Confirm-Change([string]$Text, [string]$Title = 'Änderung bestätigen') {
    [System.Windows.MessageBox]::Show("$Text`n`nVorher wird automatisch eine Sicherung angelegt.`n`nJetzt ausführen?", $Title, 'YesNo', 'Warning', 'No') -eq 'Yes'
}
function Select-OuTarget([string]$Prompt) {
    $ctx = Get-DUAdContextGui
    $t = Show-Input "$Prompt`n`nDistinguished Name, z. B.`n$ctx`nOU=Benutzer,$ctx" 'Ziel' $ctx
    if ($t) { $t.Trim() } else { $null }
}
function Get-DUAdContextGui { try { & (Get-Module DomainUpdate) { (Get-DUAdContext).Dn } } catch { '' } }

$ui.MnuGpo.Add_Click({ try {
    Show-ActionGrid 'Gruppenrichtlinien' { @(Get-DUGpo) } @('Name', 'Status', 'LinkedTo=verknüpft mit', 'UserSettings=Benutzer', 'ComputerSettings=Computer', 'UserVersion=Vers. B', 'ComputerVersion=Vers. C', 'Changed=geändert') @(
        @{ Label = 'Bericht (HTML)'; NeedSel = $true; Act = { param($s) foreach ($g in $s) { Show-DUGpoReport -Name $g.Name -ConfigPath $ui.TxtConfig.Text | Out-Null } } }
        @{ Label = 'Bearbeiten (Editor)'; NeedSel = $true; Act = { param($s) Edit-DUGpo -Name $s[0].Name -ConfigPath $ui.TxtConfig.Text } }
        @{ Label = 'Neu …'; Act = { param($s)
            $n = Show-Input 'Name der neuen GPO:' 'GPO anlegen' ''; if (-not $n) { return }
            $t = Select-OuTarget "Verknüpfen mit (leer = nicht verknüpfen):"
            if (-not (Confirm-Change "GPO '$n' anlegen$(if ($t) { " und verknüpfen mit $t" } else { ' (nicht verknüpft)' })?")) { return }
            New-DUGpo -Name $n -LinkTo $(if ($t) { @($t) } else { @() }) -Confirm:$false | Out-Null; 'reload' } }
        @{ Label = 'Kopieren …'; NeedSel = $true; Act = { param($s)
            $n = Show-Input "Name der Kopie von '$($s[0].Name)':" 'GPO kopieren' "$($s[0].Name) - Kopie"; if (-not $n) { return }
            if (-not (Confirm-Change "GPO '$($s[0].Name)' nach '$n' kopieren (nicht verknüpft)?")) { return }
            Copy-DUGpo -Name $s[0].Name -NewName $n -Confirm:$false; 'reload' } }
        @{ Label = 'Verknüpfen …'; NeedSel = $true; Act = { param($s)
            $t = Select-OuTarget "GPO '$($s[0].Name)' verknüpfen mit:"; if (-not $t) { return }
            if (-not (Confirm-Change "GPO '$($s[0].Name)' verknüpfen mit`n$t ?")) { return }
            Set-DUGpoLink -Name $s[0].Name -Target $t -Action Add -Confirm:$false -ConfigPath $ui.TxtConfig.Text; 'reload' } }
        @{ Label = 'Verknüpfung ändern …'; NeedSel = $true; Act = { param($s)
            $g = $s[0]; if (-not $g.LinkTargets) { [System.Windows.MessageBox]::Show('Die GPO ist nicht verknüpft.', 'WinDomain Toolkit') | Out-Null; return }
            $list = @($g.LinkTargets); $i = 0
            $pick = Show-Input "Verknüpfungen von '$($g.Name)':`n$(($list | ForEach-Object { $i++; "$i = $_" }) -join "`n")`n`nNummer:" 'Verknüpfung' '1'
            if (-not $pick -or [int]$pick -lt 1 -or [int]$pick -gt $list.Count) { return }
            $tgt = $list[[int]$pick - 1]
            $a = Show-Input "Aktion für $tgt :`nR = entfernen, A = ausschalten, E = einschalten, Z = erzwingen, N = nicht erzwingen" 'Verknüpfung' ''
            $act = @{ R = 'Remove'; A = 'Disable'; E = 'Enable'; Z = 'Enforce'; N = 'Unenforce' }[([string]$a).Trim().ToUpper()]; if (-not $act) { return }
            if (-not (Confirm-Change "GPO '$($g.Name)': $act an`n$tgt ?")) { return }
            Set-DUGpoLink -Name $g.Name -Target $tgt -Action $act -Confirm:$false -ConfigPath $ui.TxtConfig.Text; 'reload' } }
        @{ Label = 'Aktivieren/Deaktivieren …'; NeedSel = $true; Act = { param($s)
            $a = Show-Input "Status für '$($s[0].Name)' (aktuell: $($s[0].Status)):`n1 = alles aktiv, 2 = Benutzerteil aus, 3 = Computerteil aus, 4 = alles aus" 'GPO-Status' ''
            $st = @{ '1' = 'AllSettingsEnabled'; '2' = 'UserSettingsDisabled'; '3' = 'ComputerSettingsDisabled'; '4' = 'AllSettingsDisabled' }[([string]$a).Trim()]; if (-not $st) { return }
            if (-not (Confirm-Change "GPO '$($s[0].Name)' auf $st setzen?")) { return }
            Set-DUGpoStatus -Name $s[0].Name -Status $st -Confirm:$false -ConfigPath $ui.TxtConfig.Text; 'reload' } }
        @{ Label = 'Sichern'; Act = { param($s)
            $n = @($s | ForEach-Object Name); $b = if ($n) { Backup-DUGpo -Name $n -ConfigPath $ui.TxtConfig.Text -Comment 'manuell' } else { Backup-DUGpo -All -ConfigPath $ui.TxtConfig.Text -Comment 'manuell (alle)' }
            Add-Log "GPO-Sicherung: $($b.FullName)" } }
        @{ Label = 'Sicherungen / Wiederherstellen …'; Act = { param($s) Show-GpoBackups; 'reload' } }
        @{ Label = 'Löschen …'; NeedSel = $true; Danger = $true; Act = { param($s)
            if ([System.Windows.MessageBox]::Show("GPO '$($s[0].Name)' wirklich LÖSCHEN?`nVerknüpft mit: $($s[0].LinkedTo)`n`nVorher wird eine Sicherung angelegt.", 'GPO löschen', 'YesNo', 'Stop', 'No') -ne 'Yes') { return }
            Remove-DUGpo -Name $s[0].Name -Confirm:$false -ConfigPath $ui.TxtConfig.Text; 'reload' } }
    ) 'Lesen geht ohne RSAT. Für Bericht, Bearbeiten und Änderungen werden die RSAT-Gruppenrichtlinienverwaltungstools benötigt (Hilfe → RSAT-Tools installieren).'
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
function Show-GpoBackups {
    Show-ActionGrid 'GPO-Sicherungen' { @(Get-DUGpoBackup -ConfigPath $ui.TxtConfig.Text | Sort-Object Time -Descending) } @('Name', 'Time=Zeit', 'Comment=Kommentar', 'Folder=Ordner') @(
        @{ Label = 'Wiederherstellen …'; NeedSel = $true; Danger = $true; Act = { param($s)
            if (-not (Confirm-Change "GPO '$($s[0].Name)' auf den Stand vom $($s[0].Time) zurücksetzen?" 'GPO wiederherstellen')) { return }
            Restore-DUGpo -Name $s[0].Name -Folder $s[0].Folder -Confirm:$false -ConfigPath $ui.TxtConfig.Text; 'reload' } }
        @{ Label = 'Ordner öffnen'; NeedSel = $true; Act = { param($s) Start-Process explorer.exe -ArgumentList "`"$($s[0].Folder)`"" } }
    ) 'Sicherungen legt das WinDomain Toolkit vor jeder Änderung an (Cache\GpoBackup). Wiederherstellen sichert vorher den aktuellen Stand.'
}

$script:pwdProfile = 'Microsoft'; $script:pwdCustom = $null
function Get-PasswordSavedGui {
    # zuletzt gesetzte Kennwortwerte (Domäne bzw. dieser Computer), $null wenn noch nichts gesetzt
    try { Get-DUPasswordSaved -Area $(if ($script:IsLokal) { 'LokalKennwort' } else { 'Kennwort' }) -ConfigPath $ui.TxtConfig.Text } catch { $null }
}
function Show-PasswordValueDialog([hashtable]$Start) {
    # eigene Kennwortwerte abfragen, vorbelegt mit den aktuellen Werten der Domäne (oder den zuletzt eingegebenen)
    $cur = if ($script:IsLokal) { Get-DULocalPasswordPolicy } else { @(Get-DUPasswordPolicy | Where-Object Type -eq 'Domäne')[0] }
    $ms = Invoke-DUModuleCmd { Get-DUPasswordBaseline Microsoft }; $bsi = Invoke-DUModuleCmd { Get-DUPasswordBaseline BSI }
    $rows = [ordered]@{ MinLength = 'Minimale Kennwortlänge (Zeichen)'; History = 'Kennwortchronik (Anzahl, max. 24)'; MaxAgeDays = 'Maximales Kennwortalter (Tage, 0 = nie)'; MinAgeDays = 'Minimales Kennwortalter (Tage)'
                        LockoutThreshold = 'Kontosperrung nach Fehlversuchen (0 = nie)'; LockoutMinutes = 'Sperrdauer (Minuten, -1 = bis Admin entsperrt)'; ObservationMinutes = 'Zähler zurücksetzen nach (Minuten)' }
    $grid = ''; $i = 1
    foreach ($e in $rows.GetEnumerator()) { $grid += "<TextBlock Grid.Row='$i' Text='$($e.Value)' VerticalAlignment='Center'/><TextBox Grid.Row='$i' Grid.Column='1' Name=`"P$($e.Key)`" Margin='0,3' Padding='3'/><TextBlock Grid.Row='$i' Grid.Column='2' Name=`"H$($e.Key)`" VerticalAlignment='Center' Foreground='#555' Margin='10,0,0,0'/>"; $i++ }
    $x = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="Kennwortrichtlinie - eigene Werte" Height="500" Width="900" MinWidth="560" MinHeight="420" WindowStartupLocation="CenterOwner" FontFamily="Segoe UI" FontSize="13" ResizeMode="CanResizeWithGrip">
  <DockPanel Margin="12">
    <WrapPanel DockPanel.Dock="Bottom" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,10,0,0">
      <Button Name="PMs" Content="Microsoft-Werte eintragen" Padding="10,4" Margin="0,0,8,4"/>
      <Button Name="PBsi" Content="BSI-Werte eintragen" Padding="10,4" Margin="0,0,8,4"/>
      <Button Name="PCur" Content="Aktuelle Werte" Padding="10,4" Margin="0,0,8,4"/>
      <Button Name="PMine" Content="Meine gespeicherten Werte" Padding="10,4" Margin="0,0,24,4"/>
      <Button Name="POk" Content="Nur prüfen …" Padding="12,4" Margin="0,0,8,4"/>
      <Button Name="PSet" Padding="14,4" Margin="0,0,8,4" FontWeight="SemiBold" IsDefault="True" ToolTip="Werte in die Default Domain Policy eintragen (vorher Vorschau, Rückfrage und Sicherung)">In Richtlinie setzen …</Button>
      <Button Name="PCancel" Content="Abbrechen" Padding="12,4" IsCancel="True"/>
    </WrapPanel>
    <TextBlock Name="PIntro" DockPanel.Dock="Top" TextWrapping="Wrap" Foreground="#555" Margin="0,0,0,8" Text="Vorbelegt mit den aktuellen Werten der Domäne. Rechts zum Vergleich: aktuell | Microsoft | BSI. 'In Richtlinie setzen' trägt die Werte in die Default Domain Policy ein (vorher Vorschau, Rückfrage und Sicherung). 'Nur prüfen' vergleicht nur und ändert nichts."/>
    <Grid>
      <Grid.ColumnDefinitions><ColumnDefinition Width="300"/><ColumnDefinition Width="90"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
      <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
      <CheckBox Grid.Row="0" Grid.ColumnSpan="2" Name="PComplexity" Content="Komplexität erforderlich" Margin="0,4"/><TextBlock Grid.Row="0" Grid.Column="2" Name="HComplexity" Foreground="#555" Margin="10,4,0,0"/>
      $grid
      <TextBlock Grid.Row="8" Grid.ColumnSpan="3" Name="PNote" TextWrapping="Wrap" Foreground="#8A5A00" Margin="0,10,0,0"/>
    </Grid>
  </DockPanel>
</Window>
"@
    $d = New-DUWindow $x
    $d.Keys = @($rows.Keys); $d.Cur = $cur; $d.Ms = $ms; $d.Bsi = $bsi
    $sv = Get-PasswordSavedGui; $d.Mine = $(if ($sv) { $sv.Werte } else { $null })
    if (-not $Start -and $sv) { $Start = $sv.Werte }
    $d.Fill = { param($d, $src) foreach ($k in $d.Keys) { $d["P$k"].Text = [string]$src.$k }; $d.PComplexity.IsChecked = [bool]$src.Complexity }
    $yn = { param($b) if ($b) { 'an' } else { 'aus' } }
    foreach ($k in $d.Keys) { $d["H$k"].Text = "$($cur.$k) | $($ms[$k]) | $($bsi[$k])" }
    $d.HComplexity.Text = "$(& $yn $cur.Complexity) | $(& $yn $ms.Complexity) | $(& $yn $bsi.Complexity)"
    if ($Start) { $m = @{}; foreach ($k in @($d.Keys) + 'Complexity') { $m[$k] = $(if ($Start.ContainsKey($k) -and $null -ne $Start[$k]) { $Start[$k] } else { $cur.$k }) }; & $d.Fill $d ([pscustomobject]$m) } else { & $d.Fill $d $cur }
    $d.Window.Tag = $d
    if ($script:IsLokal) { $d.PIntro.Text = "Vorbelegt mit den aktuellen Werten dieses Computers. Rechts zum Vergleich: aktuell | Microsoft | BSI. 'In Richtlinie setzen' trägt die Werte in die lokale Sicherheitsrichtlinie ein (Vorschau, Rückfrage, vorher Sicherung)."; $d.PSet.ToolTip = 'Werte in die lokale Sicherheitsrichtlinie eintragen (vorher Vorschau, Rückfrage und Sicherung)' }
    $d.PNote.Text = 'Länge über 14 Zeichen: DomainUpdate setzt dann zusätzlich "Grenzwerte für die minimale Kennwortlänge lockern" (Windows Server 2022/2025, Windows 11). Strengere Werte nur für Admins besser als PSO.'
    $d.PMs.Add_Click({ $d = [System.Windows.Window]::GetWindow($this).Tag; & $d.Fill $d ([pscustomobject]$d.Ms) })
    $d.PBsi.Add_Click({ $d = [System.Windows.Window]::GetWindow($this).Tag; & $d.Fill $d ([pscustomobject]$d.Bsi) })
    $d.PCur.Add_Click({ $d = [System.Windows.Window]::GetWindow($this).Tag; & $d.Fill $d $d.Cur })
    if ($d.Mine) { $d.PMine.ToolTip = "Zuletzt gesetzt am $($sv.Am) ($($sv.Profil))"; $d.PMine.Add_Click({ $d = [System.Windows.Window]::GetWindow($this).Tag; $m = @{}; foreach ($k in $d.Keys) { $m[$k] = $(if ($d.Mine.ContainsKey($k)) { $d.Mine[$k] } else { $d.Cur.$k }) }; $m.Complexity = $(if ($d.Mine.ContainsKey('Complexity')) { $d.Mine.Complexity } else { $d.Cur.Complexity }); & $d.Fill $d ([pscustomobject]$m) }) }
    else { $d.PMine.Visibility = 'Collapsed' }
    $script:pwdDialogAction = 'Check'
    $d.PSet.Add_Click({ $script:pwdDialogAction = 'Set'; $this.Tag.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent))) })
    $d.PSet.Tag = $d.POk
    $d.POk.Add_Click({ $w = [System.Windows.Window]::GetWindow($this); $d = $w.Tag
        $v = @{ Complexity = [bool]$d.PComplexity.IsChecked }
        foreach ($k in $d.Keys) { $t = $d["P$k"].Text.Trim(); if ($t -notmatch '^-?\d+$') { [System.Windows.MessageBox]::Show("Bitte eine Zahl eingeben: $k", 'WinDomain Toolkit') | Out-Null; return }; $v[$k] = [int]$t }
        $err = @(Invoke-DUModuleCmd { param($v) Test-DUPasswordValueInput $v } @(, $v))
        if ($err) { [System.Windows.MessageBox]::Show(($err -join "`n"), 'WinDomain Toolkit', 'OK', 'Warning') | Out-Null; return }
        $d.Result = $v; $w.DialogResult = $true })
    if (-not $d.Window.ShowDialog()) { return $null }
    $d.Result
}
function Invoke-PasswordPolicySet {
    # Werte (Profil oder eigene) in die Default Domain Policy schreiben: Vorschau, Rückfrage, Sicherung. Rückgabe $true bei Änderung.
    $p = if ($script:pwdProfile -eq 'Eigene') { @{ Values = $script:pwdCustom } } else { @{ Profile = $script:pwdProfile } }
    $prev = Set-DUPasswordPolicy @p -WhatIf -ConfigPath $ui.TxtConfig.Text
    if (-not $prev -or $prev.Preview -eq 'keine Änderung') { $null = Set-DUPasswordPolicy @p -Confirm:$false -ConfigPath $ui.TxtConfig.Text; [System.Windows.MessageBox]::Show('Die Domänenrichtlinie entspricht bereits diesen Werten. Die Werte sind als Ihre Werte gespeichert.', 'Kennwortrichtlinie') | Out-Null; return $false }
    if (-not (Confirm-Change "Default Domain Policy ändern ($($script:pwdProfile)):`n`n$($prev.Preview -replace '; ', "`n")`n`nHinweis: Benutzer müssen ihr Kennwort erst beim nächsten Wechsel an die neue Länge anpassen." 'Kennwortrichtlinie ändern')) { return $false }
    $r = Set-DUPasswordPolicy @p -Confirm:$false -ConfigPath $ui.TxtConfig.Text
    if ($r.Changed) { Add-Log "Kennwortrichtlinie geändert, Sicherung: $($r.Backup)"; [System.Windows.MessageBox]::Show("Kennwortrichtlinie gesetzt.`nSicherung: $($r.Backup)`n`nGilt nach der Replikation auf alle Domänencontroller (meist wenige Minuten).", 'Kennwortrichtlinie', 'OK', 'Information') | Out-Null }
    [bool]$r.Changed
}
function Show-PasswordGrid {
    $title = if ($script:pwdProfile -eq 'Eigene') { 'Kennwortrichtlinie - Prüfung gegen eigene Werte' } else { "Kennwortrichtlinie - Prüfung ($($script:pwdProfile))" }
    Show-ActionGrid $title { if ($script:pwdProfile -eq 'Eigene') { @(Test-DUPasswordPolicy -Values $script:pwdCustom) } else { @(Test-DUPasswordPolicy -Profile $script:pwdProfile) } } @('Richtlinie', 'Einstellung', 'Ist', 'Empfehlung', 'Bewertung', 'Hinweis') @(
        @{ Label = 'In Richtlinie setzen (Default Domain Policy) …'; Icon = 0xE73E; Danger = $true; Act = { param($s) if (Invoke-PasswordPolicySet) { 'reload' } } }
        @{ Label = 'Eigene Werte bearbeiten / setzen …'; Icon = 0xE70F; Act = { param($s, $c)
            $v = Show-PasswordValueDialog $script:pwdCustom; if (-not $v) { return }
            $script:pwdCustom = $v; $script:pwdProfile = 'Eigene'; $c.Window.Title = 'Kennwortrichtlinie - Prüfung gegen eigene Werte'
            if ($script:pwdDialogAction -eq 'Set') { [void](Invoke-PasswordPolicySet) }; 'reload' } }
        @{ Label = 'PSO für Administratoren anlegen …'; Act = { param($s)
            if (-not (Confirm-Change "Fine-Grained Password Policy 'PSO-Administratoren' anlegen:`nLänge 16, Chronik 24, Sperre nach 5 Versuchen für 30 Minuten, kein Ablauf`nfür Domänen-Admins, Organisations-Admins, Schema-Admins")) { return }
            New-DUPasswordPso -ForAdmins -Confirm:$false; 'reload' } }
        @{ Label = 'Richtlinien und PSOs anzeigen'; Act = { param($s) Show-TableWindow 'Kennwortrichtlinien (Domäne und PSOs)' @(Get-DUPasswordPolicy) @('Name', 'Type', 'Precedence', 'AppliesTo', 'MinLength', 'History', 'Complexity', 'Reversible', 'MaxAgeDays', 'MinAgeDays', 'LockoutThreshold', 'LockoutMinutes', 'ObservationMinutes') } }
    ) 'Knopf "In Richtlinie setzen" schreibt die Werte in die Default Domain Policy (Vorschau, Rückfrage, vorher Sicherung) und setzt sie sofort am Domänenobjekt. PSOs (abweichende Richtlinien für Gruppen) brauchen RSAT AD.'
}
$ui.MnuPwd.Add_Click({ try {
    # zuletzt gesetzte Werte vorbelegen (Maßstab bleibt Ihr Profil, auch nach Neustart des Tools)
    $sv = Get-PasswordSavedGui; $def = 'M'
    if ($sv) { if ($sv.Profil -eq 'Eigene') { if (-not $script:pwdCustom) { $script:pwdCustom = $sv.Werte }; $def = 'G' } elseif ($sv.Profil -eq 'BSI') { $def = 'B' } }
    $p = Show-Input "Prüfen gegen:`nM = Microsoft Security Baseline (14 Zeichen, Sperre nach 10 Versuchen)`nB = Orientierung BSI IT-Grundschutz (12 Zeichen)`nE = eigene Werte eingeben/ändern (vorbelegt mit Ihren gespeicherten, sonst den aktuellen Werten)$(if ($sv -and $sv.Profil -eq 'Eigene') { "`nG = Ihre gespeicherten Werte (zuletzt gesetzt am $($sv.Am))" })" 'Kennwortrichtlinie' $def
    if (-not $p) { return }
    switch ($p.Trim().ToUpper()) {
        'G' { if ($sv -and $sv.Werte.Count) { $script:pwdCustom = $sv.Werte; $script:pwdProfile = 'Eigene' } else { $script:pwdProfile = 'Microsoft' } }
        'B' { $script:pwdProfile = 'BSI' }
        'E' { $v = Show-PasswordValueDialog $script:pwdCustom; if (-not $v) { return }; $script:pwdCustom = $v; $script:pwdProfile = 'Eigene'; if ($script:pwdDialogAction -eq 'Set') { [void](Invoke-PasswordPolicySet) } }
        default { $script:pwdProfile = 'Microsoft' }
    }
    Show-PasswordGrid
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })

# --- v4.2: Zuordnungsdialog (Laufwerk/Drucker) für Neu und Ändern, vorbelegt
function Show-MapDialog([ValidateSet('Drive', 'Printer')][string]$Kind, $Item, [string]$GpoDefault, [string]$Title, $Prefill) {
    $x = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="T" Height="430" Width="620" WindowStartupLocation="CenterOwner" FontFamily="Segoe UI" FontSize="13" ResizeMode="CanResizeWithGrip">
  <DockPanel Margin="12">
    <WrapPanel DockPanel.Dock="Bottom" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,10,0,0">
      <Button Name="MOk" Content="Weiter …" Padding="14,4" Margin="0,0,8,4" FontWeight="SemiBold" IsDefault="True"/>
      <Button Name="MCancel" Content="Abbrechen" Padding="12,4" IsCancel="True"/>
    </WrapPanel>
    <TextBlock Name="MInfo" DockPanel.Dock="Top" TextWrapping="Wrap" Foreground="#555" Margin="0,0,0,8"/>
    <Grid>
      <Grid.ColumnDefinitions><ColumnDefinition Width="190"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
      <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
      <TextBlock Name="MLetterL" Grid.Row="0" Text="Laufwerksbuchstabe" VerticalAlignment="Center"/><TextBox Grid.Row="0" Grid.Column="1" Name="MLetter" Width="50" HorizontalAlignment="Left" Margin="0,3" Padding="3"/>
      <TextBlock Name="MPathL" Grid.Row="1" Text="Ziel (UNC)" VerticalAlignment="Center"/><TextBox Grid.Row="1" Grid.Column="1" Name="MPath" Margin="0,3" Padding="3"/>
      <TextBlock Name="MLabelL" Grid.Row="2" Text="Bezeichnung im Explorer" VerticalAlignment="Center"/><TextBox Grid.Row="2" Grid.Column="1" Name="MLabel" Margin="0,3" Padding="3"/>
      <CheckBox Grid.Row="2" Grid.Column="1" Name="MDefault" Content="Als Standarddrucker setzen" Margin="0,6" Visibility="Collapsed"/>
      <TextBlock Grid.Row="3" Text="Nur für Gruppe(n)" VerticalAlignment="Center"/><TextBox Grid.Row="3" Grid.Column="1" Name="MGroups" Margin="0,3" Padding="3" ToolTip="mehrere mit Komma = ODER; leer = alle Benutzer"/>
      <TextBlock Grid.Row="4" Text="Systeme" VerticalAlignment="Center"/>
      <ComboBox Grid.Row="4" Grid.Column="1" Name="MSystems" Margin="0,3" SelectedIndex="0">
        <ComboBoxItem Content="nur Arbeitsplätze (empfohlen)" Tag="Clients"/><ComboBoxItem Content="nur Server" Tag="Servers"/><ComboBoxItem Content="alle Systeme" Tag="All"/>
      </ComboBox>
      <TextBlock Grid.Row="5" Text="GPO" VerticalAlignment="Center"/><ComboBox Grid.Row="5" Grid.Column="1" Name="MGpo" IsEditable="True" Margin="0,3"/>
      <TextBlock Grid.Row="6" Grid.ColumnSpan="2" Name="MHint" TextWrapping="Wrap" Foreground="#555" Margin="0,10,0,0"/>
    </Grid>
  </DockPanel>
</Window>
'@
    $d = New-DUWindow $x
    $d.Window.Title = $Title
    $d.MOk.Add_Click({ [System.Windows.Window]::GetWindow($this).DialogResult = $true })
    if ($Kind -eq 'Printer') {
        foreach ($n in 'MLetter', 'MLetterL', 'MLabel', 'MLabelL') { $d[$n].Visibility = 'Collapsed' }
        $d.MPathL.Text = 'Drucker (\\Server\Freigabe)'; $d.MDefault.Visibility = 'Visible'
    }
    try { foreach ($g in @(Get-DUGpo | Sort-Object Name)) { [void]$d.MGpo.Items.Add($g.Name) } } catch { }
    if ($Item) {
        if ($Kind -eq 'Drive') { $d.MLetter.Text = ([string]$Item.Letter).TrimEnd(':'); $d.MLabel.Text = [string]$Item.Label } else { $d.MDefault.IsChecked = [bool]$Item.Default }
        $d.MPath.Text = [string]$Item.Path
        $d.MGroups.Text = (@($Item.Groups | ForEach-Object { ([string]$_ -split '\\')[-1] }) -join ', ')
        $d.MSystems.SelectedIndex = @{ Clients = 0; Servers = 1; All = 2 }[[string]$Item.Systems]
        $d.MGpo.Text = $Item.GpoName; $d.MGpo.IsEnabled = $false
        $d.MInfo.Text = "Bestehender Eintrag in GPO '$($Item.GpoName)' (verknüpft mit $($Item.LinkedTo)). Die Änderung erfolgt in derselben GPO, alle übrigen Einstellungen des Eintrags bleiben erhalten."
        if ($Item.OtherFilters -gt 0) { $d.MGroups.IsEnabled = $false; $d.MSystems.IsEnabled = $false; $d.MHint.Text = "Zielgruppe: $($Item.Filters)`nDieser Eintrag hat weitere Zielgruppenfilter - Gruppe und Systeme bitte im GPO-Editor ändern." }
    } else {
        $d.MGpo.Text = $GpoDefault
        if ($Prefill) {
            if ($Prefill.Letter) { $d.MLetter.Text = ([string]$Prefill.Letter).TrimEnd(':') }; if ($Prefill.Path) { $d.MPath.Text = [string]$Prefill.Path }; if ($Prefill.Label) { $d.MLabel.Text = [string]$Prefill.Label }
            if ($Prefill.Groups) { $d.MGroups.Text = (@($Prefill.Groups) -join ', ') }
        }
        $d.MInfo.Text = "Neue Zuordnung. Vorgeschlagen ist die GPO, die bereits $(if ($Kind -eq 'Drive') { 'Laufwerkszuordnungen' } else { 'Druckerzuweisungen' }) enthält. Eine noch nicht vorhandene GPO wird angelegt und mit der Domäne verknüpft."
        if ($Kind -eq 'Drive') { $d.MHint.Text = 'Für persönliche Ordner %USERNAME% verwenden, z. B. \\SERVER01\Home$\%USERNAME%. Laufwerke gehören auf Arbeitsplätze, nicht auf Server.' }
    }
    if (-not $d.Window.ShowDialog()) { return $null }
    $r = @{ Path = $d.MPath.Text.Trim(); Groups = @($d.MGroups.Text -split '\s*,\s*' | Where-Object { $_ }); Systems = [string]$d.MSystems.SelectedItem.Tag; GpoName = $d.MGpo.Text.Trim()
            Letter = $d.MLetter.Text.Trim().TrimEnd(':').ToUpper(); Label = $d.MLabel.Text.Trim(); Default = [bool]$d.MDefault.IsChecked; GroupsEditable = [bool]$d.MGroups.IsEnabled }
    if (-not $r.Path -or ($Kind -eq 'Drive' -and $r.Letter -notmatch '^[A-Z]$') -or -not $r.GpoName) { [System.Windows.MessageBox]::Show('Bitte Laufwerksbuchstabe, Ziel und GPO angeben.', 'WinDomain Toolkit') | Out-Null; return $null }
    $r
}
function Invoke-DUModuleCmd([scriptblock]$Block, [object[]]$Args2) { & (Get-Module DomainUpdate) $Block @Args2 }
function Edit-DriveMapGui($Item) {
    $v = Show-MapDialog Drive $Item '' "Laufwerk $($Item.Letter) ändern"; if (-not $v) { return $false }
    $p = @{ Letter = $v.Letter; Path = $v.Path; Label = $v.Label }
    if ($v.GroupsEditable) { $p.Group = $v.Groups; $p.Systems = $v.Systems }
    $plan = Invoke-DUModuleCmd { param($c, $b) Get-DUDriveMapChange -Current $c -Bound $b @b } @($Item, $p)
    if (-not $plan.Changes) { [System.Windows.MessageBox]::Show('Keine Änderung.', 'WinDomain Toolkit') | Out-Null; return $false }
    if (-not (Confirm-Change "Laufwerk $($Item.Letter) in GPO '$($Item.GpoName)' ändern:`n`n$($plan.Changes -join "`n")" 'Laufwerkszuordnung ändern')) { return $false }
    Set-DUDriveMap -GpoName $Item.GpoName -Uid $Item.Uid @p -Confirm:$false -ConfigPath $ui.TxtConfig.Text
    $true
}
function New-DriveMapDialog([string]$Letter, [string]$Path, [string]$Label, [string]$Group, [object[]]$Existing) {
    if ($null -eq $Existing) { $Existing = @(try { Get-DUDriveMap -NoScripts } catch { }) }
    $pre = [pscustomobject]@{ Letter = $Letter; Path = $Path; Label = $Label; Groups = @($Group -split '\s*,\s*' | Where-Object { $_ }); Systems = 'Clients' }
    $gdef = Get-DUMapGpoSuggestion -Maps $Existing -Default 'DomainUpdate - Laufwerke'
    $v = Show-MapDialog Drive $null $gdef 'Neue Laufwerkszuordnung' $pre
    if (-not $v) { return $false }
    $dup = @($Existing | Where-Object { $_.Letter -eq "$($v.Letter):" })
    $warn = if ($dup) { "`n`nHinweis: $($v.Letter): ist bereits zugeordnet:`n$(@($dup | ForEach-Object { "$($_.Path) für $($_.GroupText) ($($_.Source))" }) -join "`n")" } else { '' }
    if (-not (Confirm-Change "Laufwerk $($v.Letter): -> $($v.Path)$(if ($v.Label) { " ($($v.Label))" })`nfür: $(if ($v.Groups) { $v.Groups -join ' oder ' } else { 'alle Benutzer' })`nSysteme: $($v.Systems)`nGPO: $($v.GpoName)$warn")) { return $false }
    New-DUDriveMap -Letter $v.Letter -Path $v.Path -Label $v.Label -Group $v.Groups -Systems $v.Systems -GpoName $v.GpoName -Confirm:$false -ConfigPath $ui.TxtConfig.Text
    $true
}
function Open-MapSource($Item) {
    if ($Item.ScriptPath) { Start-Process notepad.exe -ArgumentList "`"$($Item.ScriptPath)`""; return }
    if ($Item.GpoName) { Edit-DUGpo -Name $Item.GpoName -ConfigPath $ui.TxtConfig.Text; return }
    [System.Windows.MessageBox]::Show('Keine Quelle zum Öffnen.', 'WinDomain Toolkit') | Out-Null
}
$ui.MnuDrives.Add_Click({ try {
    Show-ActionGrid 'Laufwerkszuordnungen - Bestand aus allen GPOs und Anmeldeskripten' { $script:driveMaps = @(Get-DUDriveMap | Sort-Object Letter, Source); $script:driveMaps } @('Letter=LW', 'Path=Ziel', 'Label=Bezeichnung', 'GroupText=für', 'SystemsText=Systeme', 'Kind=Art', 'Source=Quelle', 'LinkedTo=GPO verknüpft mit', 'Action=Aktion') @(
        @{ Label = 'Ändern …'; Icon = 0xE70F; NeedSel = $true; Default = $true; Act = { param($s)
            $d = $s[0]
            if ($d.Kind -ne 'GPO-Einstellung') { if ([System.Windows.MessageBox]::Show("Diese Zuordnung steht im Anmeldeskript`n$($d.ScriptPath)`n`nSkript jetzt im Editor öffnen?", 'WinDomain Toolkit', 'YesNo', 'Question', 'Yes') -eq 'Yes') { Open-MapSource $d }; return }
            if (Edit-DriveMapGui $d) { 'reload' } } }
        @{ Label = 'Neue Zuordnung …'; Icon = 0xE710; Act = { param($s) if (New-DriveMapDialog -Existing @($script:driveMaps)) { 'reload' } } }
        @{ Label = 'Entfernen …'; NeedSel = $true; Danger = $true; When = { param($s) $s -and $s[0].Kind -eq 'GPO-Einstellung' }; Act = { param($s)
            $d = $s[0]; if ($d.Kind -ne 'GPO-Einstellung') { [System.Windows.MessageBox]::Show("Diese Zuordnung stammt aus einem Anmeldeskript ($($d.Source)) und muss dort entfernt werden (Skript öffnen).", 'WinDomain Toolkit') | Out-Null; return }
            if (-not (Confirm-Change "Laufwerk $($d.Letter) -> $($d.Path)`nfür $($d.GroupText), $($d.SystemsText)`naus GPO '$($d.GpoName)' entfernen?")) { return }
            Remove-DUDriveMap -GpoName $d.GpoName -Uid $d.Uid -Confirm:$false -ConfigPath $ui.TxtConfig.Text; 'reload' } }
        @{ Label = 'GPO im Editor öffnen'; Icon = 0xE7C3; NeedSel = $true; When = { param($s) $s -and $s[0].GpoName }; Act = { param($s) Edit-DUGpo -Name $s[0].GpoName -ConfigPath $ui.TxtConfig.Text } }
        @{ Label = 'Skript öffnen'; Icon = 0xE943; NeedSel = $true; When = { param($s) $s -and $s[0].ScriptPath }; Act = { param($s) Open-MapSource $s[0] } }
        @{ Label = 'Vorschläge aus Freigaben …'; Icon = 0xE82F; Act = { param($s) Start-DriveSuggestion } }
    ) 'Zuerst der Bestand: alle Laufwerkszuordnungen aus den Gruppenrichtlinien-Einstellungen JEDER GPO und aus Anmeldeskripten (NETLOGON und GPO-Skripte). Doppelklick bzw. rechte Maustaste = Ändern in derselben GPO. Neue Zuordnungen landen standardmäßig in der GPO, die bereits Laufwerke enthält.'
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
function Start-DriveSuggestion {
    Start-Detached -Command 'Get-DUDriveSuggestion' -Params @{ ConfigPath = $ui.TxtConfig.Text } -Label 'Lese Freigaben der Server und erstelle Laufwerksvorschläge …' -OnDone {
        param($out) $script:driveSug = @($out | Where-Object { $_ -and $_.Path })
        if (-not $script:driveSug) { Add-Log 'Keine Freigaben gefunden (Server erreichbar? WinRM?).'; return }
        Show-ActionGrid 'Laufwerksvorschläge' { @($script:driveSug) } @('Letter=LW', 'Path=Ziel', 'Category=Art', 'Target=für', 'Systems=Systeme', 'Reason=Begründung', 'NtfsAccess=NTFS-Rechte') @(
            @{ Label = 'Markierten Vorschlag übernehmen …'; NeedSel = $true; Act = { param($s)
                $v = $s[0]; if (-not $v.Letter -or $v.Existing) { [System.Windows.MessageBox]::Show('Für diese Freigabe gibt es keinen Vorschlag oder sie ist bereits verbunden.', 'WinDomain Toolkit') | Out-Null; return }
                [void](New-DriveMapDialog $v.Letter $v.Path $v.Share $v.Groups) } }
        ) 'Grundsatz: Laufwerke nur auf Arbeitsplätzen (und Terminalservern), über Sicherheitsgruppen zugeordnet; auf Servern und DCs keine Laufwerke (Zugriff per UNC). Die Vorschläge sind Empfehlungen - jede Übernahme wird einzeln bestätigt.'
    }
}
$ui.MnuPolicyReport.Add_Click({ try {
    Start-Detached -Command 'Export-DUPolicyReport' -Params @{ Format = @('Html', 'Pdf', 'Csv'); ConfigPath = $ui.TxtConfig.Text } -Label 'Erstelle Richtlinienbericht (GPOs, Kennwörter, Laufwerke, Vorschläge) …' -OnDone {
        param($out) $f = @($out | Where-Object { $_.FullName })[0]; if ($f) { $h = Join-Path $f.FullName 'Richtlinien.html'; if (Test-Path $h) { Start-Process $h } else { Start-Process explorer.exe -ArgumentList "`"$($f.FullName)`"" } } }
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuGpoBackups.Add_Click({ try { Show-GpoBackups } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })

# =============================================================================
# Benutzer & Gruppen (v3.8): anlegen, kopieren, Gruppen, persönliche Laufwerke, Ordnerumleitung
# =============================================================================
function Show-InitialPassword($r) {
    if (-not $r -or -not $r.InitialPassword) { return }
    try { [System.Windows.Clipboard]::SetText([string]$r.InitialPassword) } catch { }
    [System.Windows.MessageBox]::Show("Startkennwort für $($r.SamAccountName):`n`n$($r.InitialPassword)`n`n(in die Zwischenablage kopiert; wird nicht gespeichert und nicht protokolliert. Der Benutzer muss es bei der ersten Anmeldung ändern.)", 'Startkennwort', 'OK', 'Information') | Out-Null
}
function Show-NewUserForm([string]$Template) {
    $x = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="Benutzer anlegen" Height="560" Width="640" WindowStartupLocation="CenterOwner" FontFamily="Segoe UI" FontSize="13" ResizeMode="CanResizeWithGrip">
  <DockPanel Margin="12">
    <WrapPanel DockPanel.Dock="Bottom" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,8,0,0">
      <Button Name="UPreview" Content="Vorschau" Padding="12,4" Margin="0,0,8,4"/>
      <Button Name="UCreate" Content="Anlegen …" Padding="12,4" Margin="0,0,8,4" FontWeight="SemiBold"/>
      <Button Name="UClose" Content="Schließen" Padding="12,4" IsCancel="True"/>
    </WrapPanel>
    <Grid>
      <Grid.ColumnDefinitions><ColumnDefinition Width="170"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
      <Grid.RowDefinitions>
        <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/>
        <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/>
      </Grid.RowDefinitions>
      <TextBlock Grid.Row="0" Text="Vorname" VerticalAlignment="Center"/><TextBox Grid.Row="0" Grid.Column="1" Name="UGiven" Margin="0,3" Padding="3"/>
      <TextBlock Grid.Row="1" Text="Nachname" VerticalAlignment="Center"/><TextBox Grid.Row="1" Grid.Column="1" Name="USur" Margin="0,3" Padding="3"/>
      <TextBlock Grid.Row="2" Text="Anmeldename" VerticalAlignment="Center"/><TextBox Grid.Row="2" Grid.Column="1" Name="USam" Margin="0,3" Padding="3"/>
      <TextBlock Grid.Row="3" Text="Vorlage (kopieren von)" VerticalAlignment="Center"/><ComboBox Grid.Row="3" Grid.Column="1" Name="UTemplate" IsEditable="True" Margin="0,3"/>
      <TextBlock Grid.Row="4" Text="OU (leer = wie Vorlage)" VerticalAlignment="Center"/><ComboBox Grid.Row="4" Grid.Column="1" Name="UOu" IsEditable="True" Margin="0,3"/>
      <TextBlock Grid.Row="5" Text="Persönliches Laufwerk" VerticalAlignment="Center"/>
      <DockPanel Grid.Row="5" Grid.Column="1" Margin="0,3"><TextBox Name="UDrive" Width="40" Text="H:" Padding="3" Margin="0,0,6,0"/><TextBox Name="UHomeRoot" Padding="3" ToolTip="Stammpfad, z. B. \\SERVER01\Home$ - leer = wie Vorlage"/></DockPanel>
      <WrapPanel Grid.Row="6" Grid.Column="1" Margin="0,6">
        <CheckBox Name="UGroups" Content="Gruppen der Vorlage übernehmen" IsChecked="True" Margin="0,0,14,4"/>
        <CheckBox Name="UHome" Content="Persönlichen Ordner anlegen" IsChecked="True" Margin="0,0,14,4"/>
        <CheckBox Name="UChange" Content="Kennwort bei Anmeldung ändern" IsChecked="True" Margin="0,0,14,4"/>
        <CheckBox Name="UEnabled" Content="Konto aktiv" IsChecked="True" Margin="0,0,14,4"/>
      </WrapPanel>
      <TextBlock Grid.Row="7" Text="Vorschau" FontWeight="SemiBold" Margin="0,6,0,0"/>
      <TextBox Grid.Row="8" Grid.ColumnSpan="2" Name="UOut" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto" Background="#F8FAFC" Margin="0,4,0,0"/>
    </Grid>
  </DockPanel>
</Window>
'@
    $script:nu = New-DUWindow $x
    $f = $script:nu; $f.SamEdited = $false
    try { foreach ($u in @(Get-DUUser | Where-Object Enabled)) { [void]$f.UTemplate.Items.Add($u.Login) } } catch { }
    try { foreach ($o in @(Get-DUOrganizationalUnit)) { [void]$f.UOu.Items.Add($o) } } catch { }
    $cfg = Get-Config
    if ($cfg.Users -and $cfg.Users.HomeRoot) { $f.UHomeRoot.Text = $cfg.Users.HomeRoot }
    if ($cfg.Users -and $cfg.Users.HomeDrive) { $f.UDrive.Text = $cfg.Users.HomeDrive }
    $f.Pattern = if ($cfg.Users -and $cfg.Users.LoginPattern) { $cfg.Users.LoginPattern } else { '{g}.{s}' }
    if ($Template) { $f.UTemplate.Text = $Template }
    $upd = { $f = $script:nu; if (-not $f.SamEdited) { $pat = $f.Pattern; $f.Busy = $true; $f.USam.Text = & (Get-Module DomainUpdate) { param($a, $b, $c) ConvertTo-DUSamName $a $b $c } $f.UGiven.Text $f.USur.Text $pat; $f.Busy = $false } }
    $f.Upd = $upd
    $f.UGiven.Add_TextChanged({ & $script:nu.Upd }); $f.USur.Add_TextChanged({ & $script:nu.Upd })
    $f.USam.Add_TextChanged({ if (-not $script:nu.Busy) { $script:nu.SamEdited = $true } })
    $f.Params = { $f = $script:nu
        $p = @{ GivenName = $f.UGiven.Text.Trim(); Surname = $f.USur.Text.Trim(); SamAccountName = $f.USam.Text.Trim(); CopyGroups = [bool]$f.UGroups.IsChecked
                ChangePasswordAtLogon = [bool]$f.UChange.IsChecked; Enabled = [bool]$f.UEnabled.IsChecked; ConfigPath = $ui.TxtConfig.Text }
        if ($f.UTemplate.Text.Trim()) { $p.Template = $f.UTemplate.Text.Trim() }
        if ($f.UOu.Text.Trim()) { $p.Path = $f.UOu.Text.Trim() }
        if ($f.UHome.IsChecked) { if ($f.UHomeRoot.Text.Trim()) { $p.HomeRoot = $f.UHomeRoot.Text.Trim() }; if ($f.UDrive.Text.Trim()) { $p.HomeDrive = $f.UDrive.Text.Trim() } } else { $p.NoHomeFolder = $true }
        $p }
    $f.Plan = { $p = & $script:nu.Params; $plan = New-DUUser @p -WhatIf
        "Name: $($plan.Name)`nAnmeldename: $($p.SamAccountName)   UPN: $($plan.UPN)`nOU: $($plan.Path)`nAbteilung: $($plan.Department)   Firma: $($plan.Company)   Ort: $($plan.City)`nAnmeldeskript: $($plan.ScriptPath)   Profil: $($plan.ProfilePath)`nPersönliches Laufwerk: $(if ($plan.HomeDirectory) { "$($plan.HomeDrive) -> $($plan.HomeDirectory)" } else { 'keins' })`nGruppen ($(@($plan.Groups).Count)): $(@($plan.Groups | ForEach-Object { (($_ -split '(?<!\\),')[0]) -replace '^CN=' }) -join ', ')`nStartkennwort: wird erzeugt und einmal angezeigt; $(if ($p.ChangePasswordAtLogon) { 'Wechsel bei erster Anmeldung' } else { 'kein Wechselzwang' })" }
    $f.UPreview.Add_Click({ try { $script:nu.UOut.Text = & $script:nu.Plan } catch { $script:nu.UOut.Text = "FEHLER: $($_.Exception.Message)" } })
    $f.UCreate.Add_Click({ try {
        $f = $script:nu; if (-not $f.UGiven.Text.Trim() -or -not $f.USur.Text.Trim()) { [System.Windows.MessageBox]::Show('Bitte Vor- und Nachname eingeben.', 'WinDomain Toolkit') | Out-Null; return }
        $txt = & $f.Plan; $f.UOut.Text = $txt
        if ([System.Windows.MessageBox]::Show("$txt`n`nBenutzer so anlegen?", 'Benutzer anlegen', 'YesNo', 'Question', 'No') -ne 'Yes') { return }
        $p = & $f.Params; $r = New-DUUser @p -Confirm:$false
        $f.UOut.Text = "Angelegt: $($r.SamAccountName) in $($r.Path), $($r.Groups) Gruppen$(if ($r.Home) { ", Ordner $($r.Home)" })$(if ($r.GroupErrors) { "`nGruppenfehler: $($r.GroupErrors)" })"
        Show-InitialPassword $r
        $f.SamEdited = $false; $f.UGiven.Text = ''; $f.USur.Text = ''
    } catch { $script:nu.UOut.Text = "FEHLER: $($_.Exception.Message)" } })
    $f.UClose.Add_Click({ $script:nu.Window.Close() })
    [void]$f.Window.ShowDialog()
}
function Select-Group([string]$Prompt, [string]$Default = '') { $g = Show-Input $Prompt 'Gruppe' $Default; if ($g) { @($g -split '\s*,\s*' | Where-Object { $_ }) } else { @() } }

$ui.MnuUsers.Add_Click({ try {
    Show-ActionGrid 'Benutzer' { @(Get-DUUser) } @('Login=Anmeldename', 'Name', 'Enabled=aktiv', 'OU', 'Department=Abteilung', 'HomeDrive=LW', 'HomeDirectory=Basisordner', 'GroupCount=Gruppen', 'LastLogon=letzte Anmeldung', 'Groups=Gruppen (Namen)') @(
        @{ Label = 'Neu …'; Act = { param($s) Show-NewUserForm; 'reload' } }
        @{ Label = 'Kopieren (Vorlage = markiert) …'; NeedSel = $true; Act = { param($s) Show-NewUserForm $s[0].Login; 'reload' } }
        @{ Label = 'Gruppen übernehmen von …'; NeedSel = $true; Act = { param($s)
            $from = Show-Input "Gruppen welches Benutzers sollen '$($s[0].Login)' zusätzlich bekommen? (Anmeldename)" 'Gruppen übernehmen' ''; if (-not $from) { return }
            Copy-DUGroupMembership -From $from.Trim() -To $s[0].Login -WhatIf
            if (-not (Confirm-Change "Alle Gruppen von '$from', die '$($s[0].Login)' noch fehlen, hinzufügen? (Liste im Protokoll)")) { return }
            Copy-DUGroupMembership -From $from.Trim() -To $s[0].Login -Confirm:$false -ConfigPath $ui.TxtConfig.Text; 'reload' } }
        @{ Label = 'Zu Gruppe hinzufügen …'; NeedSel = $true; Act = { param($s)
            $g = Select-Group "Gruppe(n) für $(@($s.Login) -join ', ') (mehrere mit Komma):"; if (-not $g) { return }
            if (-not (Confirm-Change "$(@($s.Login) -join ', ') zu $($g -join ', ') hinzufügen?")) { return }
            foreach ($x in $g) { Set-DUGroupMember -Group $x -Add @($s.Login) -Confirm:$false -ConfigPath $ui.TxtConfig.Text }; 'reload' } }
        @{ Label = 'Aktivieren'; NeedSel = $true; Act = { param($s) if (-not (Confirm-Change "Aktivieren: $(@($s.Login) -join ', ')?")) { return }; Set-DUUser -SamAccountName @($s.Login) -Enable -Confirm:$false -ConfigPath $ui.TxtConfig.Text | Out-Null; 'reload' } }
        @{ Label = 'Deaktivieren'; NeedSel = $true; Danger = $true; Act = { param($s) if (-not (Confirm-Change "Deaktivieren: $(@($s.Login) -join ', ')?")) { return }; Set-DUUser -SamAccountName @($s.Login) -Disable -Confirm:$false -ConfigPath $ui.TxtConfig.Text | Out-Null; 'reload' } }
        @{ Label = 'Löschen …'; Icon = 0xE74D; NeedSel = $true; Danger = $true; Act = { param($s) if (Remove-UserGui @($s.Login)) { 'reload' } } }
        @{ Label = 'Gelöschte wiederherstellen …'; Icon = 0xE7A7; NoMenu = $true; Act = { param($s) Show-DeletedUsersGui; 'reload' } }
        @{ Label = 'Entsperren'; NeedSel = $true; Act = { param($s) Set-DUUser -SamAccountName @($s.Login) -Unlock -Confirm:$false -ConfigPath $ui.TxtConfig.Text | Out-Null } }
        @{ Label = 'Kennwort zurücksetzen …'; NeedSel = $true; Danger = $true; Act = { param($s)
            if (-not (Confirm-Change "Kennwort von '$($s[0].Login)' zurücksetzen? Es wird ein Startkennwort erzeugt, der Benutzer muss es bei der Anmeldung ändern.")) { return }
            $r = @(Set-DUUser -SamAccountName $s[0].Login -ResetPassword -Confirm:$false -ConfigPath $ui.TxtConfig.Text)[0]; Show-InitialPassword $r } }
        @{ Label = 'Persönliches Laufwerk anlegen …'; NeedSel = $true; Act = { param($s)
            $cfg = Get-Config; $root = Show-Input 'Stammpfad (z. B. \\SERVER01\Home$):' 'Persönliches Laufwerk' "$($cfg.Users.HomeRoot)"; if (-not $root) { return }
            $drv = Show-Input 'Laufwerksbuchstabe:' 'Persönliches Laufwerk' $(if ($cfg.Users.HomeDrive) { $cfg.Users.HomeDrive } else { 'H:' }); if (-not $drv) { return }
            $list = @($s | ForEach-Object { "$($_.Login): $($root.TrimEnd('\'))\$($_.Login)" })
            if (-not (Confirm-Change "Persönlichen Ordner anlegen (Benutzer erhält 'Ändern') und als $drv eintragen:`n$($list -join "`n")")) { return }
            foreach ($u in $s) { New-DUHomeFolder -SamAccountName $u.Login -Path "$($root.TrimEnd('\'))\$($u.Login)" -Drive $drv -Confirm:$false }; 'reload' } }
    ) 'Ändern braucht RSAT AD. Vor Änderungen wird der Stand gesichert (Cache\AdBackup). Kopieren übernimmt OU, Gruppen, Abteilung, Firma, Adresse, Anmeldeskript, Profil- und Basisordner (mit neuem Namen).'
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })

$ui.MnuGroups.Add_Click({ try {
    Show-ActionGrid 'Gruppen' { @(Get-DUGroup) } @('Name', 'Scope=Bereich', 'Type=Typ', 'Members=Mitglieder', 'MemberNames=Mitglieder (Namen)', 'MemberOf=Mitglied in', 'Description=Beschreibung', 'OU') @(
        @{ Label = 'Neu …'; Act = { param($s)
            $n = Show-Input 'Name der Gruppe (z. B. GG-Buchhaltung):' 'Gruppe anlegen' ''; if (-not $n) { return }
            $d = Show-Input 'Beschreibung (optional):' 'Gruppe anlegen' ''
            $o = Show-Input "OU (DN), leer = Container Users:" 'Gruppe anlegen' ''
            $sc = Show-Input "Bereich: G = Global (Benutzergruppe, empfohlen), L = Lokal (Domäne) für Berechtigungen, U = Universal" 'Gruppe anlegen' 'G'
            $scope = @{ G = 'Global'; L = 'DomainLocal'; U = 'Universal' }[([string]$sc).Trim().ToUpper()]; if (-not $scope) { $scope = 'Global' }
            if (-not (Confirm-Change "Sicherheitsgruppe '$n' ($scope) anlegen$(if ($o) { " in $o" })?")) { return }
            $p = @{ Name = $n.Trim(); Scope = $scope; Description = $d; Confirm = $false }; if ($o) { $p.Path = $o.Trim() }
            New-DUGroup @p; 'reload' } }
        @{ Label = 'Kopieren …'; NeedSel = $true; Act = { param($s)
            $n = Show-Input "Name der neuen Gruppe (Kopie von '$($s[0].Name)'):" 'Gruppe kopieren' ''; if (-not $n) { return }
            $m = [System.Windows.MessageBox]::Show("Auch die $($s[0].Members) Mitglieder übernehmen?`n(Mitgliedschaften in anderen Gruppen werden immer übernommen.)", 'Gruppe kopieren', 'YesNoCancel', 'Question', 'No')
            if ($m -eq 'Cancel') { return }
            if (-not (Confirm-Change "Gruppe '$n' als Kopie von '$($s[0].Name)' anlegen$(if ($m -eq 'Yes') { ' (mit Mitgliedern)' })?")) { return }
            New-DUGroup -Name $n.Trim() -CopyFrom $s[0].Name -CopyMembers ($m -eq 'Yes') -Confirm:$false; 'reload' } }
        @{ Label = 'Mitglieder hinzufügen …'; NeedSel = $true; Act = { param($s)
            $a = Select-Group "Anmeldenamen/Gruppen, die zu '$($s[0].Name)' hinzukommen (mehrere mit Komma):"; if (-not $a) { return }
            if (-not (Confirm-Change "Zu '$($s[0].Name)' hinzufügen: $($a -join ', ')?")) { return }
            Set-DUGroupMember -Group $s[0].Name -Add $a -Confirm:$false -ConfigPath $ui.TxtConfig.Text; 'reload' } }
        @{ Label = 'Mitglieder entfernen …'; NeedSel = $true; Danger = $true; Act = { param($s)
            $a = Select-Group "Aus '$($s[0].Name)' entfernen (Anmeldenamen mit Komma):`nAktuell: $($s[0].MemberNames)"; if (-not $a) { return }
            if (-not (Confirm-Change "Aus '$($s[0].Name)' entfernen: $($a -join ', ')?")) { return }
            Set-DUGroupMember -Group $s[0].Name -Remove $a -Confirm:$false -ConfigPath $ui.TxtConfig.Text; 'reload' } }
    ) 'Empfehlung: je Abteilung/Aufgabe eine globale Sicherheitsgruppe (z. B. GG-Buchhaltung), die Benutzer enthält; Rechte auf Freigaben, Laufwerke und Drucker an diese Gruppen vergeben, nie an einzelne Benutzer.'
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })

function Start-UserShareSetup([string]$Kind) {
    $isHome = $Kind -eq 'Home'
    $srv = Show-Input "Server für die Freigabe:" $(if ($isHome) { 'Freigabe für persönliche Laufwerke' } else { 'Ordnerumleitung' }) "$env:COMPUTERNAME"; if (-not $srv) { return }
    $lp = Show-Input "Lokaler Pfad auf $srv (wird angelegt), z. B. D:\$(if ($isHome) { 'Home' } else { 'Umleitung' }):" 'Freigabe' "D:\$(if ($isHome) { 'Home' } else { 'Umleitung' })"; if (-not $lp) { return }
    $sn = Show-Input 'Freigabename ($ am Ende = versteckt):' 'Freigabe' $(if ($isHome) { 'Home$' } else { 'Umleitung$' }); if (-not $sn) { return }
    $grp = Show-Input 'Für welche Gruppe (leer = Domänen-Benutzer)?' 'Freigabe' ''
    $p = @{ ComputerName = $srv.Trim(); LocalPath = $lp.Trim(); ShareName = $sn.Trim(); ConfigPath = $ui.TxtConfig.Text; Confirm = $false }; if ($grp) { $p.Group = $grp.Trim() }
    $txt = "Server $srv, Ordner $lp, Freigabe \\$srv\$sn`nNTFS (ersetzt die bisherigen Rechte des Ordners, alte werden gesichert): Administratoren + SYSTEM Vollzugriff, ERSTELLER-BESITZER Vollzugriff auf Unterordner, $(if ($grp) { $grp } else { 'Domänen-Benutzer' }) nur 'Ordner anlegen' im Stammordner`nFreigabe: Authentifizierte Benutzer + Administratoren Vollzugriff, zugriffsbasierte Aufzählung"
    if (-not $isHome) {
        $ou = Select-OuTarget 'GPO Ordnerumleitung verknüpfen mit (OU der Benutzer):'; if (-not $ou) { return }
        $p.LinkTo = $ou; $p.Remove('ShareName'); $p.ShareName = $sn.Trim()
        $txt += "`nGPO 'DomainUpdate - Ordnerumleitung' anlegen und verknüpfen mit $ou, danach Editor + Anleitung öffnen"
    }
    if (-not (Confirm-Change $txt)) { return }
    if ($isHome) {
        Start-Detached -Command 'New-DUUserShare' -Params $p -Label "Richte Freigabe \\$srv\$sn ein …" -OnDone { param($out) $o = @($out)[0]; if ($o) { Add-Log "Freigabe fertig: $(@($o.Steps) -join '; ')"; [System.Windows.MessageBox]::Show("Freigabe eingerichtet.`n`nStammpfad für persönliche Laufwerke: \\$($o.Server)\$($o.Share)`nTipp: in der Konfiguration Users.HomeRoot = '\\$($o.Server)\$($o.Share)' eintragen.", 'WinDomain Toolkit') | Out-Null } }
    }
    else { New-DUFolderRedirection @p | Out-Null }
}
$ui.MnuHomeShare.Add_Click({ try { Start-UserShareSetup 'Home' } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuRedirect.Add_Click({ try {
    $cur = @(Get-DUFolderRedirection)
    $a = [System.Windows.MessageBox]::Show("Vorhandene Ordnerumleitungen: $($cur.Count)$(if ($cur) { "`n" + (($cur | Select-Object -First 10 | ForEach-Object { "$($_.Folder) -> $($_.Target) ($($_.GpoName))" }) -join "`n") })`n`nJa = neue Ordnerumleitung einrichten (Freigabe + GPO + Anleitung)`nNein = Liste anzeigen", 'Ordnerumleitung', 'YesNoCancel', 'Question', 'Cancel')
    if ($a -eq 'Yes') { Start-UserShareSetup 'Redirect' } elseif ($a -eq 'No') { Show-TableWindow 'Ordnerumleitungen' $cur @('Folder', 'Group', 'Target', 'Status', 'GpoName') }
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })

# =============================================================================
# Drucker (v3.9)
# =============================================================================
function Get-PrintServerGui {
    # Druckserver: Konfiguration bzw. AD; sonst Server im AD nach freigegebenen Druckern absuchen und Vorschlag zur Bestätigung anzeigen
    if ($script:prnServers) { return , @($script:prnServers) }
    $s = @(try { Get-DUPrintServer -Config (Get-Config) } catch { })
    if ($s) { return , $s }
    Add-Log 'Kein Druckserver in der Konfiguration/im AD veröffentlicht - suche Server mit freigegebenen Druckern (WinRM) …'
    $window.Cursor = 'Wait'
    try { $f = @(Find-DUPrintServer) } catch { $f = @(); Add-Log "Druckserver-Suche: $(Get-ErrText $_)" } finally { $window.Cursor = $null }
    $sug = @($f | Where-Object { $_.Freigegeben -gt 0 } | ForEach-Object Server)
    if (-not $sug) { $sug = @($f | Where-Object { $_.Drucker -gt 0 } | ForEach-Object Server) }
    if (-not $sug) { $sug = @(Get-SelectedClients | ForEach-Object Target) }
    if (-not $sug) { $sug = @($env:COMPUTERNAME) }
    $lst = (@($f | ForEach-Object { "  $($_.Server): $(if ($_.Error) { 'nicht erreichbar' } else { "Druckwarteschlange $($_.Spooler), $($_.Drucker) Drucker, $($_.Freigegeben) freigegeben$(if ($_.IsDC) { ' (DC)' })" })" }) | Select-Object -First 12) -join "`n"
    $x = Show-Input "Druckserver (mehrere mit Komma). Gefunden:`n$(if ($lst) { $lst } else { '  keine Server im AD gefunden' })`n`nTipp: dauerhaft in der Konfiguration eintragen: Printers = @{ Servers = @('NAME') }" 'Druckserver wählen' ($sug -join ', ')
    if (-not $x) { return , @() }
    $script:prnServers = @($x -split '\s*,\s*' | Where-Object { $_ })
    , @($script:prnServers)
}
$ui.MnuPrinters.Add_Click({ try {
    $script:prnSrv = @(Get-PrintServerGui); if (-not $script:prnSrv) { return }
    Show-ActionGrid "Drucker ($($script:prnSrv -join ', '))" { @(Get-DUPrinter -ComputerName $script:prnSrv -ConfigPath $ui.TxtConfig.Text) } @('Server', 'Name', 'Unc=Freigabe', 'Published=im AD', 'Driver=Treiber', 'IP', 'Location=Standort', 'Status', 'Jobs=Aufträge', 'Comment=Kommentar') @(
        @{ Label = 'Neu …'; Act = { param($s)
            $srv = Show-Input 'Druckserver:' 'Drucker anlegen' "$($script:prnSrv[0])"; if (-not $srv) { return }
            $n = Show-Input 'Name des Druckers (z. B. Empfang-MFP):' 'Drucker anlegen' ''; if (-not $n) { return }
            $ip = Show-Input 'IP-Adresse des Druckers:' 'Drucker anlegen' ''; if (-not $ip) { return }
            $inv = @(Get-DUPrinterInventory -ComputerName $srv -ConfigPath $ui.TxtConfig.Text)[0]
            $drv = Show-Input "Treiber (genauer Name). Auf $srv vorhanden:`n$((@($inv.Drivers | Where-Object { $_.Name -notmatch 'Microsoft|Remote Desktop|OneNote' } | ForEach-Object Name | Select-Object -First 25)) -join "`n")`n`nNeuer Treiber: vorher Knopf 'Treiber installieren'." 'Drucker anlegen' ''; if (-not $drv) { return }
            $sh = Show-Input 'Freigabename (leer = nicht freigeben):' 'Drucker anlegen' ($n -replace '\s', '')
            $loc = Show-Input 'Standort (optional):' 'Drucker anlegen' ''
            $pub = [System.Windows.MessageBox]::Show('Im Active Directory veröffentlichen (empfohlen)?', 'Drucker anlegen', 'YesNo', 'Question', 'Yes') -eq 'Yes'
            if (-not (Confirm-Change "Drucker '$n' auf $srv anlegen:`nIP $ip, Treiber '$drv'`nFreigabe: $(if ($sh) { $sh } else { 'nein' }), Standort: $loc, im AD: $pub")) { return }
            Add-DUPrinter -ComputerName $srv -Name $n -Driver $drv -IP $ip -ShareName $sh -Location $loc -Publish:$pub -Confirm:$false -ConfigPath $ui.TxtConfig.Text | Out-Null; 'reload' } }
        @{ Label = 'Freigeben / im AD veröffentlichen'; NeedSel = $true; Act = { param($s) $p = $s[0]
            $sh = if ($p.ShareName) { $p.ShareName } else { $p.Name -replace '\s', '' }
            if (-not (Confirm-Change "Drucker '$($p.Name)' auf $($p.Server) als '$sh' freigeben und im AD veröffentlichen?")) { return }
            Set-DUPrinter -ComputerName $p.Server -Name $p.Name -Shared $true -ShareName $sh -Published $true -Confirm:$false -ConfigPath $ui.TxtConfig.Text | Out-Null; 'reload' } }
        @{ Label = 'Standort/Kommentar …'; NeedSel = $true; Act = { param($s) $p = $s[0]
            $loc = Show-Input 'Standort:' 'Drucker ändern' "$($p.Location)"; if ($null -eq $loc) { return }
            $com = Show-Input 'Kommentar:' 'Drucker ändern' "$($p.Comment)"
            if (-not (Confirm-Change "Drucker '$($p.Name)': Standort '$loc', Kommentar '$com'?")) { return }
            Set-DUPrinter -ComputerName $p.Server -Name $p.Name -Location $loc -Comment $com -Confirm:$false -ConfigPath $ui.TxtConfig.Text | Out-Null; 'reload' } }
        @{ Label = 'Per GPO zuweisen …'; NeedSel = $true; Act = { param($s) $p = $s[0]
            if (-not $p.Unc) { [System.Windows.MessageBox]::Show('Der Drucker ist nicht freigegeben.', 'WinDomain Toolkit') | Out-Null; return }
            [void](New-PrinterMapDialog $p.Unc) } }
        @{ Label = 'Weboberfläche'; NeedSel = $true; Act = { param($s) if ($s[0].IP) { Start-Process "http://$($s[0].IP)" } } }
        @{ Label = 'Treiber installieren …'; Act = { param($s) Start-PrinterDriverInstall } }
        @{ Label = 'Entfernen …'; NeedSel = $true; Danger = $true; Act = { param($s) $p = $s[0]
            if ([System.Windows.MessageBox]::Show("Drucker '$($p.Name)' auf $($p.Server) ENTFERNEN?`nFreigabe: $($p.Unc)`n`nDie Einstellungen werden vorher gesichert. Zuweisungen per GPO bleiben bestehen und müssen ggf. entfernt werden.", 'Drucker entfernen', 'YesNo', 'Stop', 'No') -ne 'Yes') { return }
            Remove-DUPrinter -ComputerName $p.Server -Name $p.Name -Confirm:$false -ConfigPath $ui.TxtConfig.Text | Out-Null; 'reload' } }
    ) 'Druckserver: Printers.Servers in der Konfiguration, sonst Server mit im AD veröffentlichten Druckern. Änderungen per WinRM, Einstellungen werden vorher gesichert (Cache\AdBackup).'
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
function Start-PrinterDriverInstall {
    Add-Type -AssemblyName System.Windows.Forms
    $dlg = New-Object System.Windows.Forms.FolderBrowserDialog; $dlg.Description = 'Ordner mit dem entpackten Druckertreiber (.inf)'
    if ($dlg.ShowDialog() -ne 'OK') { return }
    $inf = $dlg.SelectedPath
    $names = @(Get-ChildItem -LiteralPath $inf -Recurse -Filter *.inf -ErrorAction SilentlyContinue | Select-Object -First 3 | ForEach-Object { $t = Get-Content $_.FullName -Raw -ErrorAction SilentlyContinue; [regex]::Matches($t, '(?m)^\s*"([^"]{5,80})"\s*=') | Select-Object -First 8 | ForEach-Object { $_.Groups[1].Value } } | Sort-Object -Unique)
    $drv = Show-Input "Genauer Treibername (aus der .inf). Gefunden u. a.:`n$($names -join "`n")" 'Treiber installieren' "$(@($names)[0])"; if (-not $drv) { return }
    $sel = @(Get-SelectedClients)
    $tg = Show-Input "Auf welchen Rechnern? (mehrere mit Komma)`nDruckserver: $($script:prnSrv -join ', ')$(if ($sel) { "`nAngehakte Clients: $(@($sel.Name) -join ', ')" })" 'Treiber installieren' $(if ($sel) { (@($sel.Target) -join ', ') } else { ($script:prnSrv -join ', ') }); if (-not $tg) { return }
    $t = @($tg -split '\s*,\s*' | Where-Object { $_ })
    if (-not (Confirm-Change "Treiber '$drv' aus $inf auf $($t -join ', ') installieren?")) { return }
    Start-Detached -Command 'Install-DUPrinterDriver' -Params @{ ComputerName = $t; InfFolder = $inf; DriverName = $drv; Confirm = $false } -Label "Installiere Druckertreiber '$drv' auf $($t.Count) Rechner(n) …"
}
function New-PrinterMapDialog([string]$Path, [object[]]$Existing) {
    if ($null -eq $Existing) { $Existing = @(try { Get-DUPrinterMap -NoScripts -NoDeployed } catch { }) }
    $gdef = Get-DUMapGpoSuggestion -Maps $Existing -Default 'DomainUpdate - Drucker'
    $v = Show-MapDialog Printer $null $gdef 'Drucker zuweisen' ([pscustomobject]@{ Path = $Path })
    if (-not $v) { return $false }
    if ($v.Path -notmatch '^\\\\[^\\]+\\[^\\]+$') { [System.Windows.MessageBox]::Show('Drucker bitte als \\Server\Freigabe angeben.', 'WinDomain Toolkit') | Out-Null; return $false }
    $dup = @($Existing | Where-Object { $_.Path -ieq $v.Path })
    $warn = if ($dup) { "`n`nHinweis: dieser Drucker ist bereits zugewiesen:`n$(@($dup | ForEach-Object { "für $($_.GroupText) ($($_.Source))" }) -join "`n")" } else { '' }
    if (-not (Confirm-Change "Drucker $($v.Path)$(if ($v.Default) { ' (Standarddrucker)' })`nfür: $(if ($v.Groups) { $v.Groups -join ' oder ' } else { 'alle Benutzer' })`nSysteme: $($v.Systems)`nGPO: $($v.GpoName)$warn")) { return $false }
    New-DUPrinterMap -Path $v.Path -Group $v.Groups -Default:$v.Default -Systems $v.Systems -GpoName $v.GpoName -Confirm:$false -ConfigPath $ui.TxtConfig.Text
    $true
}
function Edit-PrinterMapGui($Item) {
    $v = Show-MapDialog Printer $Item '' "Druckerzuweisung $($Item.Path) ändern"; if (-not $v) { return $false }
    $p = @{ Path = $v.Path; Default = $v.Default }
    if ($v.GroupsEditable) { $p.Group = $v.Groups; $p.Systems = $v.Systems }
    if ($Item.Type -ne 'SharedPrinter') { $p.Remove('Path') }
    $plan = Invoke-DUModuleCmd { param($c, $b) Get-DUPrinterMapChange -Current $c -Bound $b @b } @($Item, $p)
    if (-not $plan.Changes) { [System.Windows.MessageBox]::Show('Keine Änderung.', 'WinDomain Toolkit') | Out-Null; return $false }
    if (-not (Confirm-Change "Druckerzuweisung in GPO '$($Item.GpoName)' ($($Item.Part)) ändern:`n`n$($plan.Changes -join "`n")" 'Druckerzuweisung ändern')) { return $false }
    Set-DUPrinterMap -GpoName $Item.GpoName -Uid $Item.Uid -Part $(if ($Item.Part -eq 'Computer') { 'Machine' } else { 'User' }) @p -Confirm:$false -ConfigPath $ui.TxtConfig.Text
    $true
}
$ui.MnuPrinterMaps.Add_Click({ try {
    Show-ActionGrid 'Druckerzuweisungen - Bestand aus allen GPOs, Bereitgestellte Drucker und Anmeldeskripte' { $script:prnMaps = @(Get-DUPrinterMap | Sort-Object Path, Source); $script:prnMaps } @('Path=Drucker', 'Default=Standard', 'GroupText=für', 'SystemsText=Systeme', 'Kind=Art', 'Part=Teil', 'Source=Quelle', 'LinkedTo=verknüpft mit', 'Action=Aktion') @(
        @{ Label = 'Ändern …'; Icon = 0xE70F; NeedSel = $true; Default = $true; Act = { param($s) $m = $s[0]
            switch ($m.Kind) {
                'Anmeldeskript' { if ([System.Windows.MessageBox]::Show("Diese Verbindung steht im Anmeldeskript`n$($m.ScriptPath)`n`nSkript jetzt im Editor öffnen?", 'WinDomain Toolkit', 'YesNo', 'Question', 'Yes') -eq 'Yes') { Open-MapSource $m }; return }
                'Bereitgestellter Drucker' { if ([System.Windows.MessageBox]::Show("Bereitgestellte Drucker (Druckverwaltung) werden in der GPO '$($m.GpoName)' unter Richtlinien > Windows-Einstellungen > Bereitgestellte Drucker gepflegt.`n`nGPO jetzt im Editor öffnen?", 'WinDomain Toolkit', 'YesNo', 'Question', 'Yes') -eq 'Yes' -and $m.GpoName) { Edit-DUGpo -Name $m.GpoName -ConfigPath $ui.TxtConfig.Text }; return }
            }
            if (Edit-PrinterMapGui $m) { 'reload' } } }
        @{ Label = 'Neue Zuweisung …'; Icon = 0xE710; Act = { param($s) if (New-PrinterMapDialog '' @($script:prnMaps | Where-Object Kind -eq 'GPO-Einstellung')) { 'reload' } } }
        @{ Label = 'Entfernen …'; NeedSel = $true; Danger = $true; When = { param($s) $s -and $s[0].Kind -eq 'GPO-Einstellung' -and $s[0].Part -eq 'Benutzer' }; Act = { param($s) $m = $s[0]
            if ($m.Kind -ne 'GPO-Einstellung' -or $m.Part -ne 'Benutzer') { [System.Windows.MessageBox]::Show("Diese Zuweisung ($($m.Kind), $($m.Part)) bitte an der Quelle ändern: GPO-Editor bzw. Skript öffnen.", 'WinDomain Toolkit') | Out-Null; return }
            if (-not (Confirm-Change "Zuweisung $($m.Path) für $($m.GroupText), $($m.SystemsText)`naus GPO '$($m.GpoName)' entfernen?")) { return }
            Remove-DUPrinterMap -GpoName $m.GpoName -Uid $m.Uid -Confirm:$false -ConfigPath $ui.TxtConfig.Text; 'reload' } }
        @{ Label = 'GPO im Editor öffnen'; Icon = 0xE7C3; NeedSel = $true; When = { param($s) $s -and $s[0].GpoName }; Act = { param($s) Edit-DUGpo -Name $s[0].GpoName -ConfigPath $ui.TxtConfig.Text } }
        @{ Label = 'Skript öffnen'; Icon = 0xE943; NeedSel = $true; When = { param($s) $s -and $s[0].ScriptPath }; Act = { param($s) Open-MapSource $s[0] } }
        @{ Label = 'Druckverwaltung öffnen'; Icon = 0xE749; NoMenu = $true; Act = { param($s) Start-Process printmanagement.msc } }
    ) 'Zuerst der Bestand: Druckerzuweisungen aus den Gruppenrichtlinien-Einstellungen JEDER GPO (Benutzer und Computer), "Bereitgestellte Drucker" der Druckverwaltung und Verbindungen aus Anmeldeskripten. Doppelklick bzw. rechte Maustaste = Ändern in derselben GPO. Neue Zuweisungen landen standardmäßig in der GPO, die bereits Drucker enthält.'
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuPrinterReport.Add_Click({ try {
    $srv = @(Get-PrintServerGui); if (-not $srv) { return }
    Start-Detached -Command 'Export-DUPrinterReport' -Params @{ ComputerName = $srv; Format = @('Html', 'Pdf', 'Csv'); ConfigPath = $ui.TxtConfig.Text } -Label 'Erstelle Druckerbericht …' -OnDone {
        param($out) $f = @($out | Where-Object { $_.FullName })[0]; if ($f) { $h = Join-Path $f.FullName 'Drucker.html'; if (Test-Path $h) { Start-Process $h } else { Start-Process explorer.exe -ArgumentList "`"$($f.FullName)`"" } } }
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })

# =============================================================================
# AD-Hygiene (v4.0)
# =============================================================================
function Start-AdHealthCheck([scriptblock]$Then) {
    Start-Detached -Command 'Get-DUAdHealth' -Params @{ ConfigPath = $ui.TxtConfig.Text } -Label 'AD-Prüfung läuft (DCs und Server per WinRM, dauert etwas) …' -OnDone $Then
}
function Show-AdHealthGrid {
    $first = @(try { Get-DUAdHealth -Cached -ConfigPath $ui.TxtConfig.Text } catch { })[0]
    $when = if ($first -and $first.Geprueft) { ([datetime]$first.Geprueft).ToString('dd.MM.yyyy HH:mm') } else { '?' }
    Show-ActionGrid "AD-Hygiene und Best Practices (Prüfung vom $when)" { @(Get-DUAdHealth -Cached -ConfigPath $ui.TxtConfig.Text) } @('@Ampel=Status', 'Bereich', 'Pruefung=Prüfung', 'Wert=Ergebnis', 'Anzahl=Objekte', 'FixText=Korrektur', 'Skript', 'Id') @(
        @{ Label = 'Details / betroffene Objekte'; NeedSel = $true; Default = $true; Icon = 0xE71E; Act = { param($s) $f = $s[0]
            Show-TableWindow "$($f.Pruefung): $($f.Wert)" (@(@($f.Objekte) | ForEach-Object { [pscustomobject]@{ Objekt = $_ } }) + @([pscustomobject]@{ Objekt = "Empfehlung: $($f.Empfehlung)" }) + @(if ($f.Doku) { [pscustomobject]@{ Objekt = "Anleitung: $($f.Doku)" } })) @('Objekt') } }
        @{ Label = 'Korrigieren …'; NeedSel = $true; Icon = 0xE90F; IconColor = '#E65100'; When = { param($sel) [bool]@($sel)[0].Fix }; Act = { param($s, $c) $f = $s[0]
            if (-not $f.Fix) {
                if ($f.Skript) { if ([System.Windows.MessageBox]::Show("Für diesen Punkt gibt es keine automatische Korrektur, aber ein fertiges PowerShell-Skript.`n`nSkript anzeigen?", 'AD-Hygiene', 'YesNo', 'Information', 'Yes') -eq 'Yes') { Show-ScriptWindow "$($f.Pruefung) - PowerShell-Skript" (Get-DUAdHealthScript -Finding $f -ConfigPath $ui.TxtConfig.Text) "AD-Hygiene_$($f.Id).ps1" }; return }
                if ($f.Doku) { if ([System.Windows.MessageBox]::Show("Für diesen Punkt gibt es keine automatische Korrektur.`n`nEmpfehlung:`n$($f.Empfehlung)`n`nAnleitung beim Hersteller (Microsoft Learn) öffnen?", 'AD-Hygiene', 'YesNo', 'Information', 'Yes') -eq 'Yes') { Start-Process $f.Doku } }
                else { [System.Windows.MessageBox]::Show("Für diesen Punkt gibt es keine automatische Korrektur.`n`nEmpfehlung:`n$($f.Empfehlung)", 'AD-Hygiene') | Out-Null }
                return }
            if ($f.Fix -eq 'DisableStale') { Start-InactiveCheck; return }   # nie pauschal: Vorschlagsliste mit Auswahl
            $tg = @($f.Ziele); $obj = @($f.Objekte)
            if ($f.Fix -in 'ClearFlags', 'ProtectedUsers' -and $tg.Count -gt 1 -and $obj.Count -eq $tg.Count) {
                $pick = Show-Input "Betroffen ($($tg.Count)):`n$((@($obj | Select-Object -First 25)) -join "`n")$(if ($obj.Count -gt 25) { "`n…" })`n`nLeer = alle. Oder nur bestimmte: Anfang der Namen mit Komma (z. B. alt.benutzer, ALT-PC)." 'Auswahl' ''
                if ($null -eq $pick) { return }
                $names = @($pick -split '\s*,\s*' | Where-Object { $_ })
                if ($names) { $idx = @(0..($obj.Count - 1) | Where-Object { $o = $obj[$_]; @($names | Where-Object { $o -like "$_*" }).Count }); $tg = @($idx | ForEach-Object { $tg[$_] }); $obj = @($idx | ForEach-Object { $obj[$_] }) }
                if (-not $tg) { [System.Windows.MessageBox]::Show('Keine passenden Objekte.', 'AD-Hygiene') | Out-Null; return }
            }
            $plan = @(Get-DUAdHealthFixPlan -Finding ([pscustomobject]@{ Fix = $f.Fix; Pruefung = $f.Pruefung; Objekte = $obj }) -Settings (Get-DUAdHealthSettingsGui))
            if ($f.Fix -in 'RecycleBin', 'Krbtgt', 'LdapSigning', 'Ntlm') { if ([System.Windows.MessageBox]::Show("$($plan -join "`n`n")`n`nBitte die Hinweise genau lesen. Fortfahren?", 'AD-Hygiene: wichtige Änderung', 'YesNo', 'Stop', 'No') -ne 'Yes') { return } }
            if (-not (Confirm-Change ($plan -join "`n`n") 'AD-Korrektur bestätigen')) { return }
            $script:ahCtx = $c
            Start-Detached -Command 'Invoke-DUAdHealthFix' -Params @{ Id = $f.Id; Target = $tg; Confirm = $false; ConfigPath = $ui.TxtConfig.Text } -Label "AD-Korrektur: $($f.Pruefung) …" -OnDone { param($out) $r = @($out)[0]
                if ($r) { [System.Windows.MessageBox]::Show("Erledigt:`n$((@($r.Steps) | Select-Object -First 25) -join "`n")$(if ($r.Errors) { "`n`nFEHLER:`n$(@($r.Errors) -join "`n")" })$(if ($r.Backup) { "`n`nSicherung: $($r.Backup)" })`n`nTipp: 'Neu prüfen' zeigt den neuen Stand.", 'AD-Hygiene', 'OK', $(if ($r.Errors) { 'Warning' } else { 'Information' })) | Out-Null } } } }
        @{ Label = 'PowerShell-Skript …'; NeedSel = $true; Icon = 0xE756; When = { param($sel) [bool]@($sel)[0].Skript }; Act = { param($s) $f = $s[0]
            if (-not $f.Skript) { [System.Windows.MessageBox]::Show('Für diesen Punkt gibt es kein fertiges Skript.', 'AD-Hygiene') | Out-Null; return }
            Show-ScriptWindow "$($f.Pruefung) - PowerShell-Skript" (Get-DUAdHealthScript -Finding $f -ConfigPath $ui.TxtConfig.Text) "AD-Hygiene_$($f.Id).ps1" } }
        @{ Label = 'Anleitung (Microsoft Learn)'; NeedSel = $true; Icon = 0xE897; When = { param($sel) [bool]@($sel)[0].Doku }; Act = { param($s) if ($s[0].Doku) { Add-Log "Öffne Anleitung: $($s[0].Doku)"; Start-Process $s[0].Doku } else { [System.Windows.MessageBox]::Show('Für diesen Punkt ist keine Anleitung hinterlegt.', 'AD-Hygiene') | Out-Null } } }
        @{ Label = 'Neu prüfen'; Icon = 0xE72C; Act = { param($s, $c) $script:ahCtx = $c; Start-AdHealthCheck { param($out) if ($script:ahCtx) { try { & $script:ahCtx.Reload $script:ahCtx } catch { } } } } }
        @{ Label = 'Bericht (HTML/PDF)'; Icon = 0xE8A5; Act = { param($s) Start-AdHealthReport $true } }
    ) 'Status: rotes Kreuz = dringend, Warndreieck = empfohlen, Haken = in Ordnung, i = zur Kenntnis. Rechte Maustaste auf einen Prüfpunkt = Details, Korrektur, fertiges PowerShell-Skript bzw. Anleitung beim Hersteller (Microsoft Learn); Doppelklick = Details. Korrekturen sind optional: immer Vorschau, Rückfrage und Sicherung (Cache\AdBackup). Punkte ohne automatische Korrektur: Empfehlung unter „Details“.'
}
function Show-ScriptWindow([string]$Title, [string]$Script, [string]$FileName) {
    $x = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="Skript" Height="700" Width="1000" WindowStartupLocation="CenterOwner" FontFamily="Segoe UI" FontSize="13">
  <DockPanel Margin="8">
    <WrapPanel DockPanel.Dock="Top" Margin="0,0,0,6">
      <Button Name="SCopy" Content="Kopieren" Padding="10,3" Margin="0,0,6,0"/>
      <Button Name="SSave" Content="Speichern …" Padding="10,3" Margin="0,0,6,0"/>
      <Button Name="SRun" Content="In PowerShell ausführen (als Admin) …" Padding="10,3" Margin="0,0,6,0"/>
      <Button Name="SIse" Content="Im Editor (ISE) öffnen" Padding="10,3" Margin="0,0,6,0"/>
    </WrapPanel>
    <TextBlock DockPanel.Dock="Top" Foreground="#555" TextWrapping="Wrap" Margin="0,0,0,6" Text="Fertiges Skript für diesen Prüfpunkt. Oben die Einstellungen anpassen (Rechner, Laufwerke, Pfade). Das Skript zeigt vor jeder Änderung an, was es tut, und fragt J/N (Standard Nein). Änderungen im Textfeld werden übernommen."/>
    <TextBox Name="SText" FontFamily="Consolas" FontSize="12" AcceptsReturn="True" AcceptsTab="True" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto" TextWrapping="NoWrap"/>
  </DockPanel>
</Window>
'@
    $w = New-DUWindow $x; $w.Window.Title = $Title; $w.SText.Text = $Script; $w.File = $FileName
    foreach ($b in 'SCopy', 'SSave', 'SRun', 'SIse') { $w[$b].Tag = $w }
    $w.SCopy.Add_Click({ [System.Windows.Clipboard]::SetText($this.Tag.SText.Text); Add-Log 'Skript in die Zwischenablage kopiert.' })
    $w.SSave.Add_Click({ try { $w = $this.Tag; $dlg = New-Object Microsoft.Win32.SaveFileDialog; $dlg.Filter = 'PowerShell (*.ps1)|*.ps1'; $dlg.FileName = $w.File
        if ($dlg.ShowDialog()) { [IO.File]::WriteAllText($dlg.FileName, $w.SText.Text, (New-Object Text.UTF8Encoding($true))); Add-Log "Skript gespeichert: $($dlg.FileName)" } } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
    $save = { param($w) $d = Join-Path (Split-Path (Get-Config).Reporting.OutputPath) 'Skripte'; New-Item -ItemType Directory -Path $d -Force | Out-Null
        $f = Join-Path $d ((Get-Date -Format 'yyyyMMdd_HHmmss_') + $w.File); [IO.File]::WriteAllText($f, $w.SText.Text, (New-Object Text.UTF8Encoding($true))); $f }
    $w.Save = $save
    $w.SIse.Add_Click({ try { $w = $this.Tag; $f = & $w.Save $w; Start-Process powershell_ise.exe -ArgumentList "`"$f`"" } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
    $w.SRun.Add_Click({ try { $w = $this.Tag
        if ([System.Windows.MessageBox]::Show("Das Skript wird gespeichert und in einem eigenen PowerShell-Fenster (als Administrator) gestartet.`nDort zeigt es an, was es tut, und fragt vor jeder Änderung J/N.`n`nStarten?", 'Skript ausführen', 'YesNo', 'Question', 'No') -ne 'Yes') { return }
        $f = & $w.Save $w; Add-Log "Starte Skript: $f"
        Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoExit', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$f`"" } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
    [void]$w.Window.ShowDialog()
}
function Get-DUAdHealthSettingsGui { $cfg = Get-Config; $d = @{ NtpServers = @('0.de.pool.ntp.org', '1.de.pool.ntp.org', 'ptbtime1.ptb.de'); DisabledOu = '' }; if ($cfg.AdHealth) { foreach ($k in @($cfg.AdHealth.Keys)) { if ($cfg.AdHealth[$k]) { $d[$k] = $cfg.AdHealth[$k] } } }; $d }
function Start-AdHealthReport([bool]$Cached) {
    Start-Detached -Command 'Export-DUAdHealthReport' -Params @{ Format = @('Html', 'Pdf', 'Csv'); Cached = $Cached; ConfigPath = $ui.TxtConfig.Text } -Label 'Erstelle Bericht AD-Prüfung …' -OnDone {
        param($out) $f = @($out | Where-Object { $_.FullName })[0]; if ($f) { $h = Join-Path $f.FullName 'AD-Pruefung.html'; if (Test-Path $h) { Start-Process $h } else { Start-Process explorer.exe -ArgumentList "`"$($f.FullName)`"" } } }
}
$ui.MnuAdHealth.Add_Click({ try { Start-AdHealthCheck { param($out) if (-not $script:lastDetachedError) { Show-AdHealthGrid } } } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
$ui.MnuAdHealthLast.Add_Click({ try { Show-AdHealthGrid } catch { Add-Log "FEHLER: $($_.Exception.Message)"; [System.Windows.MessageBox]::Show($_.Exception.Message, 'AD-Hygiene') | Out-Null } })
$ui.MnuAdHealthReport.Add_Click({ try { Start-AdHealthReport $false } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })

# =============================================================================
# Geräte-Hygiene und Windows LAPS (v4.4)
# =============================================================================
function Get-DevTargets {
    $t = @(Get-SelectedClients | ForEach-Object Target)
    if ($t) { return , $t }
    if ([System.Windows.MessageBox]::Show("Keine Geräte angehakt.`n`nAlle Computer aus dem AD prüfen (Arbeitsstationen und Server)? Das kann je nach Anzahl einige Minuten dauern.", 'Geräte-Hygiene', 'YesNo', 'Question', 'No') -ne 'Yes') { return $null }
    , @()
}
function Start-DevHealthCheck([string[]]$Targets, [scriptblock]$Then) {
    $p = @{ ConfigPath = $ui.TxtConfig.Text }; if ($Targets) { $p.ComputerName = $Targets }
    Start-Detached -Command 'Get-DUDeviceHealth' -Params $p -Label "Geräteprüfung läuft ($(if ($Targets) { "$(@($Targets).Count) Gerät(e)" } else { 'alle Computer' }), per WinRM) …" -OnDone $Then
}
function Show-SecretWindow([string]$Title, [string]$Text, [string]$Note) {
    # Kennwörter einmalig anzeigen: nicht protokolliert, nicht gespeichert
    $x = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="T" Height="420" Width="760" WindowStartupLocation="CenterOwner" FontFamily="Segoe UI" FontSize="13">
  <DockPanel Margin="10">
    <TextBlock Name="SNote" DockPanel.Dock="Top" TextWrapping="Wrap" Foreground="#8A5A00" Margin="0,0,0,8"/>
    <WrapPanel DockPanel.Dock="Bottom" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,8,0,0">
      <Button Name="SCopy" Content="In Zwischenablage kopieren" Padding="10,3" Margin="0,0,8,4"/>
      <Button Name="SClose" Content="Schließen" Padding="12,3" IsCancel="True"/>
    </WrapPanel>
    <TextBox Name="SText" FontFamily="Consolas" FontSize="14" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto"/>
  </DockPanel>
</Window>
'@
    $w = New-DUWindow $x; $w.Window.Title = $Title; $w.SText.Text = $Text; $w.SNote.Text = $Note
    $w.SCopy.Tag = $w; $w.SClose.Tag = $w
    $w.SCopy.Add_Click({ [System.Windows.Clipboard]::SetText($this.Tag.SText.Text); Add-Log 'In die Zwischenablage kopiert (Inhalt nicht protokolliert).' })
    $w.SClose.Add_Click({ $this.Tag.Window.Close() })
    [void]$w.Window.ShowDialog()
}
function Invoke-DevFixGui([object[]]$Sel) {
    $fx = @($Sel | Where-Object { $_.Fix })
    if (-not $fx) {
        $f = $Sel[0]
        if ($f.Doku -and [System.Windows.MessageBox]::Show("Für diesen Punkt gibt es keine automatische Korrektur.`n`nEmpfehlung:`n$($f.Empfehlung)`n`nAnleitung beim Hersteller öffnen?", 'Geräte-Hygiene', 'YesNo', 'Information', 'Yes') -eq 'Yes') { Start-Process $f.Doku }
        return
    }
    if (@($fx | Where-Object { $_.Fix -eq 'Laps' })) { Show-LapsSetup; $fx = @($fx | Where-Object { $_.Fix -ne 'Laps' }); if (-not $fx) { return } }
    foreach ($g in @($fx | Group-Object Id)) {
        $f = $g.Group[0]; $pcs = @($g.Group | ForEach-Object Computer | Sort-Object -Unique)
        $plan = @(Invoke-DUModuleCmd { param($x, $c, $cp) Get-DUDeviceHealthFixPlan -Fix $x -Computers $c -Settings (Get-DUDeviceHealthSettings (Import-DUConfig -Path $cp)) } @($f.Fix, $pcs, $ui.TxtConfig.Text))
        $icon = if ($f.Haertung) { 'Stop' } else { 'Warning' }
        if ([System.Windows.MessageBox]::Show("Korrektur: $($f.Pruefung)`n`n$($plan -join "`n`n")`n`nVorher werden die alten Werte gesichert (Cache\AdBackup, rückgängig über 'Rückgängig machen').`n`nJetzt ausführen?", "Geräte-Hygiene: $($f.Pruefung)", 'YesNo', $icon, 'No') -ne 'Yes') { continue }
        $window.Cursor = 'Wait'
        try { $r = Invoke-DUDeviceHealthFix -Id $f.Id -ComputerName $pcs -ConfigPath $ui.TxtConfig.Text -Confirm:$false } finally { $window.Cursor = $null }
        if ($r) { [System.Windows.MessageBox]::Show("Erledigt:`n$((@($r.Steps) | Select-Object -First 25) -join "`n")$(if ($r.Errors) { "`n`nFEHLER:`n$(@($r.Errors) -join "`n")" })$(if ($r.Reboot) { "`n`nWirksam nach Neustart: $(@($r.Reboot) -join ', ') (Neustart über Menü Computer › Neustart, das Tool startet nicht selbst neu)." })$(if ($r.Backup) { "`n`nSicherung: $($r.Backup)" })`n`nTipp: 'Neu prüfen' zeigt den neuen Stand.", 'Geräte-Hygiene', 'OK', $(if ($r.Errors) { 'Warning' } else { 'Information' })) | Out-Null }
    }
}
function Show-DevHealthGrid {
    $first = @(try { Get-DUDeviceHealth -Cached -ConfigPath $ui.TxtConfig.Text } catch { })[0]
    if (-not $first) { [System.Windows.MessageBox]::Show('Noch keine Geräteprüfung vorhanden. Bitte zuerst "Geräte prüfen" ausführen.', 'Geräte-Hygiene') | Out-Null; return }
    $when = if ($first.Geprueft) { ([datetime]$first.Geprueft).ToString('dd.MM.yyyy HH:mm') } else { '?' }
    if ($null -eq $script:dhOnlyIssues) { $script:dhOnlyIssues = $false }
    Show-ActionGrid "Geräte-Hygiene: Arbeitsstationen und Server (Prüfung vom $when)" { @(Get-DUDeviceHealth -Cached -ConfigPath $ui.TxtConfig.Text | Where-Object { -not $script:dhOnlyIssues -or $_.Ampel -in 'Rot', 'Gelb' }) } @('@Ampel=Status', 'Computer=Gerät', 'Bereich', 'Pruefung=Prüfung', 'Wert=Ergebnis', 'FixText=Korrektur', 'Id') @(
        @{ Label = 'Korrigieren …'; Icon = 0xE90F; NeedSel = $true; Danger = $true; When = { param($s) [bool]@($s | Where-Object { $_.Fix }) }; Act = { param($s) Invoke-DevFixGui $s } }
        @{ Label = 'Anleitung (Microsoft)'; Icon = 0xE897; NeedSel = $true; Default = $true; When = { param($s) [bool]@($s)[0].Doku }; Act = { param($s) Start-Process $s[0].Doku } }
        @{ Label = 'Nur Rot/Gelb an/aus'; Icon = 0xE71C; NoMenu = $true; Act = { param($s) $script:dhOnlyIssues = -not $script:dhOnlyIssues; 'reload' } }
        @{ Label = 'Neu prüfen'; Icon = 0xE72C; Act = { param($s, $c)
            $pcs = @($s | ForEach-Object { if ($_.Target) { $_.Target } else { $_.Computer } } | Sort-Object -Unique)
            if (-not $pcs) { $pcs = @($c.All | ForEach-Object { if ($_.Target) { $_.Target } else { $_.Computer } } | Sort-Object -Unique) }
            $script:dhCtx = $c; Start-DevHealthCheck $pcs { param($out) if ($script:dhCtx) { try { & $script:dhCtx.Reload $script:dhCtx } catch { } } } } }
        @{ Label = 'Rückgängig machen …'; Icon = 0xE7A7; NoMenu = $true; Act = { param($s)
            $dlg = New-Object Microsoft.Win32.OpenFileDialog; $dlg.Filter = 'Sicherung Geräte-Korrektur (Geraete_*.json)|Geraete_*.json'
            $dlg.InitialDirectory = Join-Path (Invoke-DUModuleCmd { param($p) Get-DUVulnCacheDir (Import-DUConfig -Path $p) } @($ui.TxtConfig.Text)) 'AdBackup'
            if (-not $dlg.ShowDialog()) { return }
            $j = @(Read-DUJsonArray -Path $dlg.FileName)
            $txt = @($j | ForEach-Object { "$($_.Server): $($_.Fix) - $(@($_.Before.PSObject.Properties | ForEach-Object { "$(($_.Name -split '\|')[-1]) = $($_.Value)" }) -join ', ')" }) -join "`n"
            if (-not (Confirm-Change "Alte Werte wiederherstellen:`n`n$txt" 'Geräte-Korrektur rückgängig machen')) { return }
            $r = @(Restore-DUDeviceHealthFix -Path $dlg.FileName -Confirm:$false)
            [System.Windows.MessageBox]::Show((@($r | ForEach-Object { "$($_.Computer): $(if ($_.Ok) { @($_.Steps) -join ', ' } else { "FEHLER $($_.Error)" })" }) -join "`n"), 'Rückgängig', 'OK', 'Information') | Out-Null } }
        @{ Label = 'LAPS / WS_Admin …'; Icon = 0xE72E; NoMenu = $true; Act = { param($s) Show-LapsStatusGrid } }
        @{ Label = 'Bericht (HTML/PDF)'; Icon = 0xE8A5; NoMenu = $true; Act = { param($s) Start-DevHealthReport } }
    ) 'Status: rotes Kreuz = dringend, Warndreieck = empfohlen, Haken = in Ordnung, i = Information. Zeile anklicken = Empfehlung und Herstellerlink unten. Korrekturen sind optional (Härtung extra gekennzeichnet): immer Vorschau, Rückfrage und Sicherung der alten Werte; das Tool startet nie selbst neu.' { param($r)
        $t = "$($r.Computer) - $($r.Pruefung) ($($r.Bereich), $($r.Ampel))`nErgebnis: $($r.Wert)"
        if ($r.Empfehlung) { $t += "`nEmpfehlung: $($r.Empfehlung)" }
        if ($r.FixText) { $t += "`nKorrektur per Tool: $($r.FixText)$(if ($r.Haertung) { ' - Härtung, optional, erst an einzelnen Geräten testen' })" }
        if ($r.Doku) { $t += "`nAnleitung beim Hersteller: $($r.Doku)" }
        $t }
}
function Start-DevHealthReport {
    Start-Detached -Command 'Export-DUDeviceHealthReport' -Params @{ Format = @('Html', 'Pdf', 'Csv'); Cached = $true; ConfigPath = $ui.TxtConfig.Text } -Label 'Erstelle Bericht Geräteprüfung …' -OnDone {
        param($out) $f = @($out | Where-Object { $_.FullName })[0]; if ($f) { $h = Join-Path $f.FullName 'Geraete-Pruefung.html'; if (Test-Path $h) { Start-Process $h } else { Start-Process explorer.exe -ArgumentList "`"$($f.FullName)`"" } } }
}
function Show-LapsSetup {
    $cfg = Get-Config
    $sch = Test-DULapsSchema
    $an = 'WS_Admin'; if ($cfg.DeviceHealth -and $cfg.DeviceHealth.AdminName) { $an = [string]$cfg.DeviceHealth.AdminName }
    $intro = "Windows LAPS (in Windows 11 und Server 2025 eingebaut) legt auf jedem Gerät das Konto $an an, vergibt ein eigenes Zufallskennwort je Gerät, sichert es verschlüsselt im AD und wechselt es regelmäßig.`n`nAD-Schema für Windows LAPS: $(if ($sch.WindowsLaps) { 'bereits erweitert' } else { 'NOCH NICHT erweitert' })$(if ($sch.LegacyLaps) { "`nAltes Microsoft LAPS: im Schema vorhanden" })`n`nAnleitung: $($sch.Doku)`n`nWeiter?"
    if ([System.Windows.MessageBox]::Show($intro, 'Windows LAPS einrichten', 'YesNo', 'Information', 'Yes') -ne 'Yes') { return }
    $ouDef = [string]$cfg.Targets.SearchBase; if (-not $ouDef) { $ouDef = Get-DUAdContextGui }
    $ou = Show-Input "OU(s) mit den Computern (DN, mehrere mit Semikolon ; trennen). Unter-OUs gelten mit.`nTipp: Server-OU zusätzlich angeben, wenn auch Server ein lokales $an bekommen sollen (nicht für Domänencontroller)." 'LAPS: Ziel-OUs' $ouDef
    if (-not $ou) { return }
    $ous = @($ou -split '\s*;\s*' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $name = Show-Input 'Name des lokalen Admin-Kontos:' 'LAPS: Kontoname' $an; if (-not $name) { return }
    $upd = $false
    if (-not $sch.WindowsLaps) {
        if ([System.Windows.MessageBox]::Show("Das AD-Schema muss einmalig für Windows LAPS erweitert werden (Update-LapsADSchema).`n`n- von Microsoft so vorgesehen und unkritisch, aber NICHT rückgängig zu machen`n- Sie müssen Mitglied der Gruppe Schema-Admins sein`n`nSchema jetzt mit erweitern?", 'LAPS: AD-Schema', 'YesNo', 'Stop', 'No') -ne 'Yes') { return }
        $upd = $true
    }
    $p = @{ OrgUnit = $ous; AccountName = $name.Trim(); ConfigPath = $ui.TxtConfig.Text }; if ($upd) { $p.UpdateSchema = $true }
    $prev = Initialize-DULaps @p -WhatIf
    if (-not (Confirm-Change ((@($prev.Plan)) -join "`n") 'Windows LAPS einrichten')) { return }
    $window.Cursor = 'Wait'
    try { $r = Initialize-DULaps @p -Confirm:$false } finally { $window.Cursor = $null }
    if ($r) { [System.Windows.MessageBox]::Show("Erledigt:`n$(@($r.Steps) -join "`n")`n`nDie Geräte übernehmen die Richtlinie beim nächsten Gruppenrichtlinien-Abgleich (spätestens nach ca. 90 Minuten oder gpupdate /force). Danach erscheint das Kennwort unter 'LAPS: Stand / Kennwort anzeigen'.", 'Windows LAPS', 'OK', 'Information') | Out-Null }
}
function Show-LapsStatusGrid {
    Show-ActionGrid 'Windows LAPS: Stand je Computer' { @(Get-DULapsStatus) } @('Computer', 'LAPS', 'Ablauf=Kennwort läuft ab', 'Verschluesselt=verschlüsselt') @(
        @{ Label = 'Kennwort anzeigen …'; Icon = 0xE8D7; NeedSel = $true; Default = $true; When = { param($s) @($s)[0].LAPS -ne 'kein LAPS' }; Act = { param($s)
            $r = @(Get-DULapsPassword -ComputerName @($s | ForEach-Object Computer))
            $txt = (@($r | ForEach-Object { "$($_.Computer)`r`n  Konto:    $($_.Konto)`r`n  Kennwort: $($_.Kennwort)`r`n  gesetzt:  $($_.Gesetzt)   läuft ab: $($_.Ablauf)   $(if ($_.Quelle -like 'Fehler*') { $_.Quelle })" })) -join "`r`n`r`n"
            Show-SecretWindow 'LAPS-Kennwort' $txt 'Das Kennwort wird nicht protokolliert. Nach der Benutzung setzt LAPS es automatisch neu (Standard: nach 24 Stunden) - oder sofort mit "Kennwort jetzt neu setzen".' } }
        @{ Label = 'Kennwort jetzt neu setzen …'; Icon = 0xE72C; NeedSel = $true; Danger = $true; Act = { param($s)
            $pcs = @($s | ForEach-Object Computer); if (-not (Confirm-Change "LAPS-Kennwort neu setzen auf:`n$($pcs -join ', ')" 'LAPS')) { return }
            $r = @(Reset-DULapsPassword -ComputerName $pcs -Confirm:$false); [System.Windows.MessageBox]::Show((@($r | ForEach-Object { "$($_.Computer): $(if ($_.Ok) { 'neu gesetzt' } else { "FEHLER $($_.Error)" })" }) -join "`n"), 'LAPS') | Out-Null; 'reload' } }
        @{ Label = 'LAPS einrichten …'; Icon = 0xE72E; NoMenu = $true; Act = { param($s) Show-LapsSetup; 'reload' } }
        @{ Label = 'Anleitung (Microsoft)'; Icon = 0xE897; NoMenu = $true; Act = { param($s) Start-Process 'https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview' } }
    ) 'Kennwörter werden nur auf Anforderung angezeigt (nur berechtigte Admins) und nie protokolliert. Ablauf leer = Gerät hat noch kein Kennwort im AD gesichert.'
}
function New-LocalAdminGui {
    $sel = @(Get-SelectedClients | ForEach-Object Target)
    if (-not $sel) { [System.Windows.MessageBox]::Show('Bitte zuerst die Geräte in der Liste anhaken.', 'Lokales Admin-Konto') | Out-Null; return }
    $cfg = Get-Config; $an = 'WS_Admin'; if ($cfg.DeviceHealth -and $cfg.DeviceHealth.AdminName) { $an = [string]$cfg.DeviceHealth.AdminName }
    if ([System.Windows.MessageBox]::Show("Empfohlen ist Windows LAPS (Kennwort wechselt automatisch, liegt verschlüsselt im AD).`n`nNotlösung: auf $($sel.Count) Gerät(en) ein lokales Konto $an mit eigenem Zufallskennwort je Gerät anlegen?`nDie Kennwörter werden NUR EINMAL angezeigt (nicht gespeichert, nicht protokolliert). Geräte, auf denen LAPS das Konto verwaltet, werden übersprungen.", 'Lokales Admin-Konto', 'YesNo', 'Warning', 'No') -ne 'Yes') { return }
    $reset = ([System.Windows.MessageBox]::Show("Falls $an schon vorhanden ist: Kennwort neu setzen?", 'Lokales Admin-Konto', 'YesNo', 'Question', 'No') -eq 'Yes')
    $window.Cursor = 'Wait'
    try { $r = @(New-DULocalAdmin -ComputerName $sel -Name $an -ResetPassword:$reset -Confirm:$false) } finally { $window.Cursor = $null }
    $txt = (@($r | ForEach-Object { "$($_.Computer)   $($_.Konto)   $(if ($_.Kennwort) { $_.Kennwort } else { '-' })   $($_.Status)" })) -join "`r`n"
    Show-SecretWindow "Lokales Konto $an" $txt 'JETZT sicher notieren (z. B. Kennwort-Tresor): Die Kennwörter werden nicht gespeichert und nicht protokolliert.'
}
function Start-PrnHealthCheck([scriptblock]$Then) {
    $srv = @(Get-PrintServerGui); if (-not $srv) { Add-Log 'Druckerprüfung abgebrochen: kein Druckserver gewählt.'; return }
    Start-Detached -Command 'Get-DUPrinterHealth' -Params @{ ConfigPath = $ui.TxtConfig.Text; ComputerName = $srv } -Label "Druckerprüfung läuft ($($srv -join ', ') per WinRM, Drucker per SNMP) …" -OnDone $Then
}
function Invoke-PrnFixGui([object[]]$Sel) {
    $fx = @($Sel | Where-Object { $_.Fix })
    if (-not $fx) {
        $f = $Sel[0]
        if ($f.Doku -and [System.Windows.MessageBox]::Show("Für diesen Punkt gibt es keine automatische Korrektur.`n`nEmpfehlung:`n$($f.Empfehlung)`n`nAnleitung öffnen?", 'Druckerhygiene', 'YesNo', 'Information', 'Yes') -eq 'Yes') { Start-Process $f.Doku }
        return
    }
    foreach ($g in @($fx | Group-Object Id)) {
        $f = $g.Group[0]
        $tg = @($g.Group | ForEach-Object { if ($_.Objekt -eq '(Server)') { $_.Server } else { "$($_.Server)\$($_.Objekt)" } } | Sort-Object -Unique)
        $plan = @(Invoke-DUModuleCmd { param($x, $o, $cp) Get-DUPrinterHealthFixPlan -Fix $x -Objects $o -Settings (Get-DUPrinterHealthSettings (Import-DUConfig -Path $cp)) } @($f.Fix, $tg, $ui.TxtConfig.Text))
        $icon = if ($f.Haertung) { 'Stop' } else { 'Warning' }
        if ([System.Windows.MessageBox]::Show("Korrektur: $($f.Pruefung)`n`n$($plan -join "`n`n")`n`nVorher werden die alten Werte gesichert (Cache\AdBackup, rückgängig über 'Rückgängig machen').`n`nJetzt ausführen?", "Druckerhygiene: $($f.Pruefung)", 'YesNo', $icon, 'No') -ne 'Yes') { continue }
        $window.Cursor = 'Wait'
        try { $r = Invoke-DUPrinterHealthFix -Id $f.Id -Target $tg -ConfigPath $ui.TxtConfig.Text -Confirm:$false } finally { $window.Cursor = $null }
        if ($r) { [System.Windows.MessageBox]::Show("Erledigt:`n$((@($r.Steps) | Select-Object -First 25) -join "`n")$(if ($r.Errors) { "`n`nFEHLER:`n$(@($r.Errors) -join "`n")" })$(if ($r.Backup) { "`n`nSicherung: $($r.Backup)" })`n`nTipp: 'Neu prüfen' zeigt den neuen Stand.", 'Druckerhygiene', 'OK', 'Information') | Out-Null }
    }
}
function Set-PrnLocationGui([object]$Row) {
    if ($Row.Objekt -eq '(Server)') { return }
    $cur = @(Get-DUPrinter -ComputerName $Row.Target -ConfigPath $ui.TxtConfig.Text | Where-Object { $_.Name -eq $Row.Objekt })[0]
    $loc = Show-Input "Standort für $($Row.Objekt) (z. B. EG/Empfang):" 'Drucker: Standort' $(if ($cur) { [string]$cur.Location } else { '' })
    if (-not $loc) { return }
    $com = Show-Input "Kommentar für $($Row.Objekt) (z. B. A4 Farbe, Duplex, Scan):" 'Drucker: Kommentar' $(if ($cur) { [string]$cur.Comment } else { '' })
    if ($null -eq $com) { return }
    if (-not (Confirm-Change "Drucker $($Row.Server)\$($Row.Objekt) ändern:`nStandort: $loc`nKommentar: $com`n`nDie alten Einstellungen werden gesichert (Cache\AdBackup)." 'Drucker ändern')) { return }
    Set-DUPrinter -ComputerName $Row.Target -Name $Row.Objekt -Location $loc -Comment $com -ConfigPath $ui.TxtConfig.Text -Confirm:$false | Out-Null
    Add-Log "Drucker $($Row.Objekt): Standort/Kommentar gesetzt."
}
function Show-PrnHealthGrid {
    $first = @(try { Get-DUPrinterHealth -Cached -ConfigPath $ui.TxtConfig.Text } catch { })[0]
    if (-not $first) { [System.Windows.MessageBox]::Show('Noch keine Druckerprüfung vorhanden. Bitte zuerst "Druckerhygiene prüfen" ausführen.', 'Druckerhygiene') | Out-Null; return }
    $when = if ($first.Geprueft) { ([datetime]$first.Geprueft).ToString('dd.MM.yyyy HH:mm') } else { '?' }
    if ($null -eq $script:phOnlyIssues) { $script:phOnlyIssues = $false }
    Show-ActionGrid "Druckerhygiene (Prüfung vom $when)" { @(Get-DUPrinterHealth -Cached -ConfigPath $ui.TxtConfig.Text | Where-Object { -not $script:phOnlyIssues -or $_.Ampel -in 'Rot', 'Gelb' }) } @('@Ampel=Status', 'Server', 'Objekt=Drucker', 'Pruefung=Prüfung', 'Wert=Ergebnis', 'FixText=Korrektur') @(
        @{ Label = 'Korrigieren …'; Icon = 0xE90F; NeedSel = $true; Danger = $true; When = { param($s) [bool]@($s | Where-Object { $_.Fix }) }; Act = { param($s) Invoke-PrnFixGui $s } }
        @{ Label = 'Standort/Kommentar setzen …'; Icon = 0xE70F; NeedSel = $true; Danger = $true; When = { param($s) @($s)[0].Objekt -ne '(Server)' }; Act = { param($s) Set-PrnLocationGui @($s)[0]; 'reload' } }
        @{ Label = 'Anleitung öffnen'; Icon = 0xE897; NeedSel = $true; Default = $true; When = { param($s) [bool]@($s)[0].Doku }; Act = { param($s) Start-Process $s[0].Doku } }
        @{ Label = 'Herstellerseite (Treiber/Firmware)'; Icon = 0xE896; NeedSel = $true; When = { param($s) [bool]@($s)[0].HerstellerLink }; Act = { param($s) Start-Process $s[0].HerstellerLink } }
        @{ Label = 'Nur Rot/Gelb an/aus'; Icon = 0xE71C; NoMenu = $true; Act = { param($s) $script:phOnlyIssues = -not $script:phOnlyIssues; 'reload' } }
        @{ Label = 'Neu prüfen'; Icon = 0xE72C; Act = { param($s, $c) $script:phCtx = $c; Start-PrnHealthCheck { param($out) if ($script:phCtx) { try { & $script:phCtx.Reload $script:phCtx } catch { } } } } }
        @{ Label = 'Rückgängig machen …'; Icon = 0xE7A7; NoMenu = $true; Act = { param($s)
            $dlg = New-Object Microsoft.Win32.OpenFileDialog; $dlg.Filter = 'Sicherung Drucker-Korrektur (Drucker_*.json)|Drucker_*.json'
            $dlg.InitialDirectory = Join-Path (Invoke-DUModuleCmd { param($p) Get-DUVulnCacheDir (Import-DUConfig -Path $p) } @($ui.TxtConfig.Text)) 'AdBackup'
            if (-not $dlg.ShowDialog()) { return }
            $j = @(Read-DUJsonArray -Path $dlg.FileName)
            $txt = @($j | ForEach-Object { "$($_.Server): $($_.Fix) - $(@($_.Before.PSObject.Properties | ForEach-Object { "$(($_.Name -split '\|')[-1]) = $($_.Value)" }) -join ', ')" }) -join "`n"
            if (-not (Confirm-Change "Alte Werte wiederherstellen:`n`n$txt" 'Drucker-Korrektur rückgängig machen')) { return }
            $r = @(Restore-DUPrinterHealthFix -Path $dlg.FileName -Confirm:$false)
            [System.Windows.MessageBox]::Show((@($r | ForEach-Object { "$($_.Computer): $(if ($_.Ok) { @($_.Steps) -join ', ' } else { "FEHLER $($_.Error)" })" }) -join "`n"), 'Rückgängig', 'OK', 'Information') | Out-Null } }
        @{ Label = 'Bericht (HTML/PDF)'; Icon = 0xE8A5; NoMenu = $true; Act = { param($s) Start-PrnHealthReport } }
    ) 'Status: rotes Kreuz = dringend, Warndreieck = empfohlen, Haken = in Ordnung, i = Information. Zeile anklicken = Empfehlung, Vorschlag und Links unten. Standard-Kennwörter werden nie ausprobiert, nur als Hinweis genannt. Korrekturen: immer Vorschau, Rückfrage und Sicherung.' { param($r)
        $t = "$($r.Server)\$($r.Objekt) - $($r.Pruefung) ($($r.Bereich), $($r.Ampel))`nErgebnis: $($r.Wert)"
        if ($r.Empfehlung) { $t += "`nEmpfehlung: $($r.Empfehlung)" }
        if ($r.Vorschlag) { $t += "`nNamensvorschlag: $($r.Vorschlag)" }
        if ($r.FixText) { $t += "`nKorrektur per Tool: $($r.FixText)$(if ($r.Haertung) { ' - Härtung, optional' })" }
        if ($r.Doku) { $t += "`nAnleitung: $($r.Doku)" }
        if ($r.HerstellerLink -and $r.HerstellerLink -ne $r.Doku) { $t += "`n$($r.Hersteller) (Treiber/Firmware): $($r.HerstellerLink)" }
        $t }
}
function Start-PrnHealthReport {
    Start-Detached -Command 'Export-DUPrinterHealthReport' -Params @{ Format = @('Html', 'Pdf', 'Csv'); Cached = $true; ConfigPath = $ui.TxtConfig.Text } -Label 'Erstelle Bericht Druckerprüfung …' -OnDone {
        param($out) $f = @($out | Where-Object { $_.FullName })[0]; if ($f) { $h = Join-Path $f.FullName 'Drucker-Pruefung.html'; if (Test-Path $h) { Start-Process $h } else { Start-Process explorer.exe -ArgumentList "`"$($f.FullName)`"" } } }
}
$ui.MnuPrnHealth.Add_Click({ try { Start-PrnHealthCheck { param($out) if (-not $script:lastDetachedError) { Show-PrnHealthGrid } } } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuPrnHealthLast.Add_Click({ try { Show-PrnHealthGrid } catch { Add-Log "FEHLER: $(Get-ErrText $_)"; [System.Windows.MessageBox]::Show($_.Exception.Message, 'Druckerhygiene') | Out-Null } })
$ui.MnuPrnHealthReport.Add_Click({ try { Start-PrnHealthReport } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
function Remove-UserGui([string[]]$Logins) {
    $chk = @(Get-DUUserRemovalCheck -SamAccountName $Logins)
    $blocked = @($chk | Where-Object { -not $_.Found -or $_.Block })
    $ok = @($chk | Where-Object { $_.Found -and -not $_.Block })
    if (-not $ok) { [System.Windows.MessageBox]::Show("Nichts zu löschen:`n$((@($blocked | ForEach-Object { "$($_.Login): $($_.Block)" })) -join "`n")", 'Benutzer löschen', 'OK', 'Information') | Out-Null; return $false }
    $rb = $false; try { $rb = Test-DUAdRecycleBin } catch { }
    if (-not $rb) {
        $a = [System.Windows.MessageBox]::Show("Der AD-Papierkorb ist NICHT aktiviert. Ohne ihn kann ein gelöschter Benutzer nicht wiederhergestellt werden (nur neu anlegen mit neuer SID - Rechte und Gruppen gehen verloren; DomainUpdate sichert aber alle Attribute und Gruppen als Datei).`n`nAD-Papierkorb jetzt aktivieren? (Microsoft-Empfehlung; nicht rückgängig zu machen, braucht Organisations-Admins)`n`nJa = aktivieren, Nein = ohne Papierkorb weiter, Abbrechen = nichts löschen", 'AD-Papierkorb', 'YesNoCancel', 'Warning', 'Cancel')
        if ($a -eq 'Cancel') { return $false }
        if ($a -eq 'Yes') { try { $rb = [bool](Enable-DUAdRecycleBin -Confirm:$false) } catch { [System.Windows.MessageBox]::Show("AD-Papierkorb konnte nicht aktiviert werden:`n$($_.Exception.Message)", 'AD-Papierkorb', 'OK', 'Error') | Out-Null; return $false } }
    }
    $homeMode = 'Keep'
    if (@($ok | Where-Object { $_.HomeDirectory })) {
        $a = [System.Windows.MessageBox]::Show("Basisordner (persönliches Laufwerk) der Benutzer:`n$((@($ok | Where-Object { $_.HomeDirectory } | ForEach-Object { "$($_.Login): $($_.HomeDirectory)" })) -join "`n")`n`nJa = archivieren (umbenennen in <Name>_geloescht_<Datum>)`nNein = unverändert lassen`nAbbrechen = nichts löschen", 'Basisordner', 'YesNoCancel', 'Question', 'No')
        if ($a -eq 'Cancel') { return $false }; if ($a -eq 'Yes') { $homeMode = 'Archive' }
    }
    $warn = @($ok | Where-Object { @($_.Warnings).Count })
    $txt = "Benutzer LÖSCHEN:`n$((@($ok | ForEach-Object { "  $($_.Login) ($($_.Name))" })) -join "`n")"
    if ($blocked) { $txt += "`n`nWird nicht gelöscht:`n$((@($blocked | ForEach-Object { "  $($_.Login): $($_.Block)" })) -join "`n")" }
    if ($warn) { $txt += "`n`nACHTUNG:`n$((@($warn | ForEach-Object { "  $($_.Login): $(@($_.Warnings) -join '; ')" })) -join "`n")" }
    $txt += "`n`nVorher werden alle Attribute und Gruppen gesichert (Cache\AdBackup).$(if ($rb) { ' Wiederherstellen über "Gelöschte wiederherstellen …".' } else { ' AD-Papierkorb ist aus.' })$(if ($homeMode -eq 'Archive') { ' Basisordner werden umbenannt.' })"
    if (-not (Confirm-Change $txt 'Benutzer löschen')) { return $false }
    $force = $false
    if ($warn) {
        if ([System.Windows.MessageBox]::Show("Wirklich auch die Konten mit Warnung löschen?`n$((@($warn | ForEach-Object Login)) -join ', ')`n`nNein = nur die Konten ohne Warnung löschen.", 'Benutzer löschen', 'YesNo', 'Stop', 'No') -eq 'Yes') { $force = $true }
    }
    $window.Cursor = 'Wait'
    try { $r = @(Remove-DUUser -SamAccountName @($ok | ForEach-Object Login) -HomeFolder $homeMode -Force:$force -Confirm:$false -ConfigPath $ui.TxtConfig.Text) } finally { $window.Cursor = $null }
    [System.Windows.MessageBox]::Show((@($r | ForEach-Object { "$($_.Login): $($_.Message)$(if ($_.Home) { " - Basisordner $($_.Home)" })" }) -join "`n"), 'Benutzer löschen', 'OK', 'Information') | Out-Null
    $true
}
function Show-DeletedUsersGui {
    if (-not (Test-DUAdRecycleBin)) { [System.Windows.MessageBox]::Show('Der AD-Papierkorb ist nicht aktiviert - gelöschte Benutzer lassen sich nicht wiederherstellen. Die Sicherungen der Attribute liegen unter Cache\AdBackup (UserDelete_*.json).', 'Gelöschte Benutzer') | Out-Null; return }
    Show-ActionGrid 'Gelöschte Benutzer (AD-Papierkorb)' { @(Get-DUDeletedUser) } @('Login=Anmeldename', 'Name', 'Geloescht=gelöscht am', 'OU=frühere OU') @(
        @{ Label = 'Wiederherstellen'; Icon = 0xE7A7; NeedSel = $true; Default = $true; Act = { param($s)
            if (-not (Confirm-Change "Wiederherstellen (mit SID, Gruppen und Attributen):`n$(@($s.Login) -join ', ')" 'Benutzer wiederherstellen')) { return }
            foreach ($x in $s) { Restore-DUDeletedUser -SamAccountName $x.Login -Confirm:$false }; 'reload' } }
    ) 'Wiederhergestellte Konten sind wieder so aktiv bzw. deaktiviert wie vor dem Löschen.'
}
# --- Clientprüfung (Vorprüfung + Reparatur) ----------------------------------------
function Start-ClientCheck([string[]]$Targets) {
    $p = @{ ConfigPath = $ui.TxtConfig.Text }; if ($Targets) { $p.ComputerName = $Targets }
    Start-Detached -Command 'Test-DUClientReadiness' -Params $p -Label "Clientprüfung läuft ($(if ($Targets) { "$(@($Targets).Count) Rechner" } else { 'alle Rechner' }): Netz, WinRM, Rechte, SYSTEM-Testaufgabe, winget …) …" -OnDone {
        param($out)
        if ($script:lastDetachedError) { return }
        # Ergebnis je Rechner auch in der Hauptliste (Spalte Worker) zeigen
        foreach ($g in @($out | Group-Object Target)) {
            $c = Find-Client $g.Name; if (-not $c) { continue }
            $rot = @($g.Group | Where-Object Ampel -eq 'Rot'); $gelb = @($g.Group | Where-Object Ampel -eq 'Gelb')
            $c.Worker = if ($rot) { "Prüfung: $(@($rot | ForEach-Object Pruefung) -join ', ')" } elseif ($gelb) { "Prüfung ok, Hinweise: $(@($gelb | ForEach-Object Pruefung) -join ', ')" } else { 'Prüfung ok' }
        }
        if ($script:ccCtx -and $script:ccCtx.Window.IsVisible) { try { & $script:ccCtx.Reload $script:ccCtx } catch { } } else { Show-ClientCheckGrid }
    }
}
function Start-ClientRepair([object[]]$Rows, [string]$OnlyFix) {
    $pcs = @($Rows | ForEach-Object Target | Sort-Object -Unique)
    if (-not $pcs) { return }
    $fixes = if ($OnlyFix) { @($OnlyFix) } else { @($Rows | Where-Object Fix | ForEach-Object FixText | Sort-Object -Unique) }
    if (-not $OnlyFix -and -not @($Rows | Where-Object Fix)) { [System.Windows.MessageBox]::Show('Für die markierten Punkte gibt es keine automatische Reparatur. Die Abhilfe steht unten im Detailbereich.', 'Clientprüfung') | Out-Null; return }
    $q = "Auf $($pcs.Count) Rechner(n) reparieren?`n$((@($pcs | ForEach-Object { ($_ -split '\.')[0] }) | Select-Object -First 10) -join ', ')`n`nSchritte: $($fixes -join ', ')`n`nKein Neustart. Danach wird automatisch neu geprüft."
    if ([System.Windows.MessageBox]::Show($q, 'Clients reparieren', 'YesNo', 'Question', 'No') -ne 'Yes') { return }
    $p = @{ ComputerName = $pcs; ConfigPath = $ui.TxtConfig.Text; Confirm = $false }
    if ($OnlyFix) { $p.Fix = $OnlyFix }
    Start-Detached -Command 'Repair-DUClient' -Params $p -Label "Repariere $($pcs.Count) Rechner …" -OnDone {
        param($out)
        $r = @($out | Where-Object { $_.PSObject.Properties['Steps'] })
        $txt = (@($r | ForEach-Object { "$(($_.ComputerName -split '\.')[0]): $(if ($_.Ok) { @($_.Steps) -join ', ' } else { "FEHLER $(@($_.Errors) -join '; ')" })" })) -join "`n"
        if ($txt) { [System.Windows.MessageBox]::Show($txt, 'Reparatur', 'OK', $(if (@($r | Where-Object { -not $_.Ok })) { 'Warning' } else { 'Information' })) | Out-Null }
        if ($script:ccCtx -and $script:ccCtx.Window.IsVisible) { try { & $script:ccCtx.Reload $script:ccCtx } catch { } }
    }
}
function Show-ClientCheckGrid {
    $first = @(try { Test-DUClientReadiness -Cached -ConfigPath $ui.TxtConfig.Text } catch { })[0]
    if (-not $first) { [System.Windows.MessageBox]::Show('Noch keine Clientprüfung vorhanden. Bitte zuerst "Clients prüfen und reparieren" ausführen.', 'Clientprüfung') | Out-Null; return }
    if ($null -eq $script:ccOnlyIssues) { $script:ccOnlyIssues = $true }
    $script:ccCtx = $null
    Show-ActionGrid 'Clientprüfung: kann das Toolkit diese Rechner zuverlässig bedienen?' {
        $all = @(Test-DUClientReadiness -Cached -ConfigPath $ui.TxtConfig.Text)
        $bad = @($all | Where-Object { $_.Ampel -in 'Rot', 'Gelb' } | ForEach-Object Computer | Sort-Object -Unique)
        @($all | Where-Object { -not $script:ccOnlyIssues -or $_.Ampel -in 'Rot', 'Gelb' -or ($_.Id -eq 'C01' -and $_.Computer -notin $bad) } | Sort-Object Computer, Id) } @('@Ampel=Status', 'Computer=Rechner', 'Bereich', 'Pruefung=Prüfung', 'Wert=Ergebnis', 'FixText=Reparatur') @(
        @{ Label = 'Reparieren …'; Icon = 0xE90F; NeedSel = $true; Default = $true; Act = { param($s, $c) $script:ccCtx = $c; Start-ClientRepair $s } }
        @{ Label = 'Worker neu installieren'; Icon = 0xE896; NeedSel = $true; Act = { param($s, $c) $script:ccCtx = $c; Start-ClientRepair $s 'InstallWorker' } }
        @{ Label = 'Neu prüfen'; Icon = 0xE72C; Act = { param($s, $c)
            $script:ccCtx = $c
            $pcs = @($s | ForEach-Object Target | Sort-Object -Unique)
            if (-not $pcs) { $pcs = @($c.All | ForEach-Object Target | Sort-Object -Unique) }
            Start-ClientCheck $pcs } }
        @{ Label = 'Nur Probleme an/aus'; Icon = 0xE71C; NoMenu = $true; Act = { param($s) $script:ccOnlyIssues = -not $script:ccOnlyIssues; 'reload' } }
        @{ Label = 'Anleitung (Microsoft)'; Icon = 0xE897; NeedSel = $true; When = { param($s) [bool]@($s)[0].Doku }; Act = { param($s) Start-Process $s[0].Doku } }
        @{ Label = 'Per GPO verteilen …'; Icon = 0xE7C3; NoMenu = $true; Act = { param($s) Start-WorkerGpo } }
    ) 'Prüft genau den Weg, den Updates und Software-Installation nehmen: Netz und WinRM, Adminrechte, Ausführungsrichtlinie, Aufgabenplanung, eine Testaufgabe als SYSTEM, winget als SYSTEM, Lesezugriff auf Cache/Paket, Uhrzeit, Speicher, Worker. Rotes Kreuz = verhindert die Installation, Warndreieck = kann stören. Doppelklick = reparieren (wo möglich), sonst steht die Abhilfe unten.' { param($r)
        $t = "$($r.Computer) - $($r.Pruefung) ($($r.Bereich), $($r.Ampel))`nErgebnis: $($r.Wert)"
        if ($r.Hinweis) { $t += "`nAbhilfe: $($r.Hinweis)" }
        if ($r.FixText) { $t += "`nAutomatische Reparatur: $($r.FixText) (Knopf 'Reparieren …')" }
        if ($r.Doku) { $t += "`nAnleitung: $($r.Doku)" }
        $t }
}
function Start-WorkerGpo {
    $cfg = Get-Config
    $ou = [string]$cfg.Targets.SearchBase; if (-not $ou) { $ou = Get-DUAdContextGui }
    $intro = "Der Worker wird dann automatisch per Gruppenrichtlinie verteilt, ganz ohne WinRM:`n`n" +
             "1. Das Client-Paket kommt auf eine Freigabe$(if ($cfg.Deployment.PackageShare) { " ($($cfg.Deployment.PackageShare))" } else { ' (wird als DomainUpdate-Client$ auf diesem Server angelegt, Domänencomputer: Lesen)' }).`n" +
             "2. GPO 'DomainUpdate - Worker verteilen': installiert sofort beim nächsten Gruppenrichtlinien-Update und prüft danach bei jedem Start und täglich. Fehlt der Worker, ist er veraltet oder beschädigt oder fehlt der Task, wird er repariert.`n" +
             "3. Nach einem Toolkit-Update holen sich die Clients die neue Version selbst.`n`nProtokoll am Client: C:\ProgramData\DomainUpdate-Setup\install.log`n`nWeiter?"
    if ([System.Windows.MessageBox]::Show($intro, 'Worker per GPO verteilen', 'YesNo', 'Question', 'Yes') -ne 'Yes') { return }
    $ou = Show-Input "OU mit den Clients (die GPO wird dort verknüpft):" 'Worker per GPO verteilen' $ou
    if (-not $ou) { return }
    Start-Background -Command 'Enable-DUWorkerGpo' -Params @{ TargetOU = $ou.Trim(); ConfigPath = $ui.TxtConfig.Text; Confirm = $false } -Label 'Richte die Worker-Verteilung per GPO ein …' -OnDone {
        param($out) $r = @($out | Where-Object { $_.PSObject.Properties['GpoName'] })[0]
        if ($r) { [System.Windows.MessageBox]::Show("Fertig.`n`nGPO: $($r.GpoName)`nOU: $($r.TargetOU)`nPaket: $($r.PackageShare)`n`nDie Clients installieren den Worker beim nächsten Gruppenrichtlinien-Update (spätestens ca. 2 Stunden, sofort mit 'gpupdate /force' am Client oder einem Neustart). Kontrolle: Einrichtung > Worker > Clients prüfen.", 'Worker per GPO verteilen', 'OK', 'Information') | Out-Null }
    }
}
$ui.MnuClientCheck.Add_Click({ try { $t = Get-DevTargets; if ($null -eq $t) { return }; Start-ClientCheck $t } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuClientCheckLast.Add_Click({ try { Show-ClientCheckGrid } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuWorkerGpo.Add_Click({ try { Start-WorkerGpo } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuDevHealth.Add_Click({ try { $t = Get-DevTargets; if ($null -eq $t) { return }; Start-DevHealthCheck $t { param($out) if (-not $script:lastDetachedError) { Show-DevHealthGrid } } } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuDevHealthLast.Add_Click({ try { Show-DevHealthGrid } catch { Add-Log "FEHLER: $(Get-ErrText $_)"; [System.Windows.MessageBox]::Show($_.Exception.Message, 'Geräte-Hygiene') | Out-Null } })
$ui.MnuDevHealthReport.Add_Click({ try { Start-DevHealthReport } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuLaps.Add_Click({ try { Show-LapsSetup } catch { Add-Log "FEHLER: $(Get-ErrText $_)"; [System.Windows.MessageBox]::Show($_.Exception.Message, 'Windows LAPS', 'OK', 'Error') | Out-Null } })
$ui.MnuLapsStatus.Add_Click({ try { Show-LapsStatusGrid } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
function Start-NetDevCheck([bool]$Rescan, [scriptblock]$Then) {
    $p = @{ ConfigPath = $ui.TxtConfig.Text }; if ($Rescan) { $p.Rescan = $true }
    Start-Detached -Command 'Get-DUNetDeviceHealth' -Params $p -Label "Prüfe Netzwerkgeräte und Fernwartungskarten ($(if ($Rescan) { 'neuer Netzwerkscan' } else { 'Geräte aus der letzten Netzwerkdokumentation' }); SNMP, Weboberfläche, Redfish - ohne Anmeldung) …" -OnDone $Then
}
function Show-NetDevGrid {
    $first = @(try { Get-DUNetDeviceHealth -Cached -ConfigPath $ui.TxtConfig.Text } catch { })[0]
    if (-not $first) { [System.Windows.MessageBox]::Show('Noch keine Prüfung der Netzwerkgeräte vorhanden. Bitte zuerst "Netzwerkgeräte prüfen" ausführen.', 'Netzwerkgeräte') | Out-Null; return }
    $when = if ($first.Geprueft) { ([datetime]$first.Geprueft).ToString('dd.MM.yyyy HH:mm') } else { '?' }
    if ($null -eq $script:ndOnlyIssues) { $script:ndOnlyIssues = $false }
    Show-ActionGrid "Netzwerkgeräte und Fernwartungskarten (Prüfung vom $when)" { @(Get-DUNetDeviceHealth -Cached -ConfigPath $ui.TxtConfig.Text | Where-Object { -not $script:ndOnlyIssues -or $_.Ampel -in 'Rot', 'Gelb' }) } @('@Ampel=Status', 'Geraet=Gerät', 'Typ', 'Pruefung=Prüfung', 'Wert=Ergebnis') @(
        @{ Label = 'Link öffnen (Anleitung/Hersteller)'; Icon = 0xE897; NeedSel = $true; Default = $true; When = { param($s) [bool]@($s)[0].Doku }; Act = { param($s) Start-Process $s[0].Doku } }
        @{ Label = 'Herstellerseite (Firmware)'; Icon = 0xE896; NeedSel = $true; When = { param($s) [bool]@($s)[0].HerstellerLink }; Act = { param($s) Start-Process $s[0].HerstellerLink } }
        @{ Label = 'Lücken zum Modell (NVD)'; Icon = 0xE7BA; NeedSel = $true; When = { param($s) [bool]@($s)[0].NvdLink }; Act = { param($s) Start-Process $s[0].NvdLink } }
        @{ Label = 'Weboberfläche öffnen'; Icon = 0xE774; NeedSel = $true; Act = { param($s) Start-Process "https://$(@($s)[0].IP)/" } }
        @{ Label = 'Firmware der Fernwartungskarte auslesen …'; Icon = 0xE950; NeedSel = $true; When = { param($s) [string]@($s)[0].Typ -like 'Fernwartung*' }; Act = { param($s)
            $ip = @($s)[0].IP
            $cred = Get-Credential -Message "Konto der Fernwartungskarte $ip (nur lesen genügt). Das Kennwort wird nicht gespeichert und nicht protokolliert."
            if (-not $cred) { return }
            $window.Cursor = 'Wait'
            try { $fw = @(Get-DUOobFirmware -IP $ip -Credential $cred) } finally { $window.Cursor = $null }
            Show-TableWindow "Firmware-Stände über $ip (Redfish)" $fw @('Komponente', 'Version', 'Datum', 'Aktualisierbar') } }
        @{ Label = 'Nur Rot/Gelb an/aus'; Icon = 0xE71C; NoMenu = $true; Act = { param($s) $script:ndOnlyIssues = -not $script:ndOnlyIssues; 'reload' } }
        @{ Label = 'Neu prüfen'; Icon = 0xE72C; NoMenu = $true; Act = { param($s, $c) $script:ndCtx = $c; Start-NetDevCheck $false { param($out) if ($script:ndCtx) { try { & $script:ndCtx.Reload $script:ndCtx } catch { } } } } }
        @{ Label = 'Netz neu scannen und prüfen'; Icon = 0xE968; NoMenu = $true; Act = { param($s, $c) $script:ndCtx = $c; Start-NetDevCheck $true { param($out) if ($script:ndCtx) { try { & $script:ndCtx.Reload $script:ndCtx } catch { } } } } }
        @{ Label = 'Bericht (HTML/PDF)'; Icon = 0xE8A5; NoMenu = $true; Act = { param($s) Start-NetDevReport } }
    ) 'Geräte aus der Netzwerkdokumentation ohne Windows-PCs und Drucker. Erkennung ohne Anmeldung (SNMP nur lesen, Startseite der Weboberfläche, Redfish-Dienststamm). Standard-Zugangsdaten sind nur Hinweise - DomainUpdate probiert sie nie aus. Firmware-Updates über die Weboberfläche bzw. das Werkzeug des Herstellers (Link).' { param($r)
        $t = "$($r.Geraet) - $($r.Pruefung) ($($r.Ampel))`nTyp: $($r.Typ)$(if ($r.Hersteller) { ", Hersteller: $($r.Hersteller)" })`nErgebnis: $($r.Wert)"
        if ($r.Empfehlung) { $t += "`nEmpfehlung: $($r.Empfehlung)" }
        if ($r.Doku) { $t += "`nLink: $($r.Doku)" }
        if ($r.HerstellerLink -and $r.HerstellerLink -ne $r.Doku) { $t += "`nFirmware beim Hersteller: $($r.HerstellerLink)" }
        if ($r.NvdLink) { $t += "`nLücken zum Modell (NVD): $($r.NvdLink)" }
        $t }
}
function Start-NetDevReport {
    Start-Detached -Command 'Export-DUNetDeviceHealthReport' -Params @{ Format = @('Html', 'Pdf', 'Csv'); Cached = $true; ConfigPath = $ui.TxtConfig.Text } -Label 'Erstelle Bericht Netzwerkgeräte …' -OnDone {
        param($out) $f = @($out | Where-Object { $_.FullName })[0]; if ($f) { $h = Join-Path $f.FullName 'Netzwerkgeraete.html'; if (Test-Path $h) { Start-Process $h } else { Start-Process explorer.exe -ArgumentList "`"$($f.FullName)`"" } } }
}
function Start-DriverCheck {
    $t = @(Get-SelectedClients | ForEach-Object Target)
    if (-not $t) { [System.Windows.MessageBox]::Show('Bitte zuerst die Geräte in der Liste anhaken (Arbeitsstationen und/oder Server).', 'Treiber und BIOS') | Out-Null; return }
    Start-Detached -Command 'Get-DUDriverInventory' -Params @{ ComputerName = $t; ConfigPath = $ui.TxtConfig.Text } -Label "Lese Treiber und BIOS von $($t.Count) Gerät(en) (WinRM) …" -OnDone { param($out) $script:drvRows = @($out | Where-Object { $_.Id }); if ($script:drvRows) { Show-DriverGrid } }
}
function Show-DriverGrid {
    Show-ActionGrid 'Treiber und BIOS der Geräte' { @($script:drvRows) } @('@Ampel=Status', 'Computer=Gerät', 'Pruefung=Prüfung', 'Wert=Ergebnis') @(
        @{ Label = 'Herstellerseite (Treiber/BIOS)'; Icon = 0xE896; NeedSel = $true; Default = $true; When = { param($s) [bool]@($s)[0].Doku }; Act = { param($s) Start-Process $s[0].Doku } }
        @{ Label = 'Dell: nach neuen Treibern/BIOS suchen'; Icon = 0xE721; NeedSel = $true; When = { param($s) [bool]@($s | Where-Object { $_.Id -eq 'D03' -and $_.Wert -like 'installiert*' }) }; Act = { param($s)
            $pcs = @($s | Where-Object { $_.Id -eq 'D03' -and $_.Wert -like 'installiert*' } | ForEach-Object Computer | Sort-Object -Unique)
            $window.Cursor = 'Wait'
            try { $r = @(Invoke-DUDellCommandUpdate -ComputerName $pcs -Scan) } finally { $window.Cursor = $null }
            $rows = @(foreach ($x in $r) { if (@($x.Updates).Count) { foreach ($u in $x.Updates) { [pscustomobject]@{ Computer = $x.Computer; Name = $u.Name; Version = $u.Version; Kategorie = $u.Kategorie; Dringlichkeit = $u.Dringlichkeit } } } else { [pscustomobject]@{ Computer = $x.Computer; Name = "keine Updates (Exit $($x.ExitCode))"; Version = ''; Kategorie = ''; Dringlichkeit = '' } } })
            Show-TableWindow 'Dell Command | Update: verfügbare Updates' $rows @('Computer', 'Name', 'Version', 'Kategorie', 'Dringlichkeit') } }
        @{ Label = 'Dell: Updates installieren (ohne Neustart) …'; Icon = 0xE896; NeedSel = $true; Danger = $true; When = { param($s) [bool]@($s | Where-Object { $_.Id -eq 'D03' -and $_.Wert -like 'installiert*' }) }; Act = { param($s)
            $pcs = @($s | Where-Object { $_.Id -eq 'D03' -and $_.Wert -like 'installiert*' } | ForEach-Object Computer | Sort-Object -Unique)
            if (-not (Confirm-Change "Dell Command | Update installiert alle verfügbaren Dell-Updates (Treiber, BIOS, Firmware) auf:`n$($pcs -join ', ')`n`nOhne Neustart - BIOS/Firmware werden beim nächsten Neustart eingespielt (Neustart über das Menü Computer › Neustart, das Tool startet nicht selbst neu).`nVorher am besten 'nach neuen Treibern suchen' ansehen." 'Dell-Updates installieren')) { return }
            Start-Detached -Command 'Invoke-DUDellCommandUpdate' -Params @{ ComputerName = $pcs; Apply = $true; Confirm = $false } -Label "Dell-Updates werden installiert auf $($pcs -join ', ') …" -OnDone { param($out) Show-TableWindow 'Dell Command | Update: Ergebnis' @($out) @('Computer', 'Mode', 'ExitCode', 'Output') } } }
        @{ Label = 'Neu lesen'; Icon = 0xE72C; NoMenu = $true; Act = { param($s) Start-DriverCheck } }
    ) 'Treiber ohne Microsoft-Treiber, Alter nach Treiberdatum. Dell-Geräte: neue Treiber/BIOS mit Dell Command | Update suchen und optional installieren (ohne Neustart). Andere Hersteller: Link zur Treiberseite.' { param($r)
        "$($r.Computer) - $($r.Pruefung) ($($r.Ampel))`nErgebnis: $($r.Wert)$(if ($r.Empfehlung) { "`nEmpfehlung: $($r.Empfehlung)" })$(if ($r.Doku) { "`nHersteller: $($r.Doku)" })" }
}
# ------------------------------ Überwachung (v4.7) ------------------------------
function Show-VulnOverviewGrid([object[]]$Rows) {
    $script:vulnRows = @($Rows)
    if (-not $script:vulnRows) { [System.Windows.MessageBox]::Show('Keine offenen Updates in den Läufen der letzten 30 Tage gefunden (oder noch kein Scan). Bitte zuerst die Computer scannen.', 'Offene Updates') | Out-Null; return }
    Show-ActionGrid 'Offene Updates nach Dringlichkeit (letzter Lauf je Computer)' { @($script:vulnRows) } @('@Ampel=Status', 'Prioritaet=Priorität', 'Name', 'Anzahl=PCs', 'KEV', 'Frist=CISA-Frist', 'EPSS') @(
        @{ Label = 'Beschreibung öffnen (Microsoft/KEV)'; Icon = 0xE897; NeedSel = $true; Default = $true; When = { param($s) [bool]@($s)[0].Doku }; Act = { param($s) Start-Process @($s)[0].Doku } }
        @{ Label = 'CVE in der NVD öffnen'; Icon = 0xE7BA; NeedSel = $true; When = { param($s) [bool]@($s)[0].CVEs }; Act = { param($s) $c = ((@($s)[0].KEV, @($s)[0].CVEs | Where-Object { $_ }) -join ',' -split '[, ]+' | Where-Object { $_ -match '^CVE-' })[0]; if ($c) { Start-Process "https://nvd.nist.gov/vuln/detail/$c" } } }
        @{ Label = 'Betroffene Computer in der Liste anhaken'; Icon = 0xE73A; NeedSel = $true; Act = { param($s)
            $pcs = @($s | ForEach-Object { ([string]$_.Computer) -split ',\s*' } | Where-Object { $_ } | Sort-Object -Unique)
            $n = 0; foreach ($it in @($clients)) { $nm = ([string]$it.Name -split '\.')[0].ToUpper(); if ($pcs -contains $nm) { $it.Selected = $true; $n++ } }
            Add-Log "Überwachung: $n Computer angehakt ($($pcs -join ', ')) - jetzt z. B. 'Auswahl installieren'." } }
        @{ Label = 'Neu laden'; Icon = 0xE72C; NoMenu = $true; Act = { param($s) Start-VulnOverview } }
    ) 'Grundlage: letzter Scan- bzw. Installationslauf je Computer (Details.csv der letzten 30 Tage), nur noch offene Updates/Pakete. P1 = aktiv ausgenutzte Lücke (CISA KEV) - bis zur CISA-Frist schließen; P2 = hohe Ausnutzungswahrscheinlichkeit (EPSS) oder kritisch. Installation wie gewohnt über die Hauptliste.' { param($r)
        $t = "$($r.Name) ($($r.Prioritaet))`nTyp: $($r.Typ)$(if ($r.Id) { ", Id: $($r.Id)" })$(if ($r.Schweregrad) { ", Schweregrad: $($r.Schweregrad)" })`nBetroffen ($($r.Anzahl)): $($r.Computer)"
        if ($r.KEV) { $t += "`nAktiv ausgenutzt (KEV): $($r.KEV)$(if ($r.Frist) { ", CISA-Frist $($r.Frist) $($r.FristStatus)" })" }
        if ($r.EPSS) { $t += "`nEPSS (Ausnutzungswahrscheinlichkeit 30 Tage): $([math]::Round([double]$r.EPSS * 100, 1)) %" }
        if ($r.CVEs) { $t += "`nCVEs: $($r.CVEs)" }
        if ($r.Hinweis) { $t += "`nHinweis: $($r.Hinweis)" }
        if ($r.Doku) { $t += "`nLink: $($r.Doku)" }
        $t }
}
function Start-VulnOverview {
    Start-Detached -Command 'Get-DUVulnOverview' -Params @{ ConfigPath = $ui.TxtConfig.Text } -Label 'Werte die letzten Läufe aller Computer aus (KEV/EPSS) …' -OnDone { param($out) if (-not $script:lastDetachedError) { Show-VulnOverviewGrid @($out | Where-Object { $_.Prioritaet }) } }
}
function Start-CertCheck {
    Start-Detached -Command 'Get-DUCertificateHealth' -Params @{ ConfigPath = $ui.TxtConfig.Text } -Label 'Prüfe Zertifikate: Server aus dem AD (WinRM), HTTPS-Weboberflächen aus dem Netzwerkscan, eigene Adressen …' -OnDone { param($out) if (-not $script:lastDetachedError) { $script:certRows = @($out | Where-Object { $_.Ampel }); Show-CertGrid } }
}
function Show-CertGrid {
    if ($null -eq $script:certOnlyIssues) { $script:certOnlyIssues = $true }
    Show-ActionGrid 'Zertifikate: Ablauf' { @($script:certRows | Where-Object { -not $script:certOnlyIssues -or $_.Ampel -ne 'Grün' }) } @('@Ampel=Status', 'Quelle', 'Name', 'Ablauf', 'Tage', 'Speicher=Art') @(
        @{ Label = 'Anleitung öffnen'; Icon = 0xE897; NeedSel = $true; Default = $true; When = { param($s) [bool]@($s)[0].Doku }; Act = { param($s) Start-Process @($s)[0].Doku } }
        @{ Label = 'Fingerabdruck kopieren'; Icon = 0xE8C8; NeedSel = $true; When = { param($s) [bool]@($s)[0].Fingerabdruck }; Act = { param($s) [System.Windows.Clipboard]::SetText([string]@($s)[0].Fingerabdruck); Add-Log "Fingerabdruck kopiert: $(@($s)[0].Fingerabdruck)" } }
        @{ Label = 'Adressen (Monitoring.Urls) …'; Icon = 0xE774; NoMenu = $true; Act = { param($s)
            $cur = @(Get-DUMonitorUrl -ConfigPath $ui.TxtConfig.Text)
            $v = Show-Input "Monitoring.Urls - zusätzliche HTTPS-Adressen für die Zertifikatsprüfung (mehrere mit Komma).`nBeispiele: mail.firma.de, portal.firma.de:8443, https://cloud.firma.de/`n`nServer aus dem AD und Geräte mit Weboberfläche aus dem Netzwerkscan werden automatisch geprüft - hier nur Zusätzliches (Mailserver, Webseite, VPN, Cloud).`nGespeichert in der Konfiguration ($($ui.TxtConfig.Text)); nur diese Zeile wird geändert, vorher Sicherung." 'Monitoring.Urls bearbeiten' ($cur -join ', ')
            if ($null -eq $v) { return }
            $new = @($v -split '\s*[,;]\s*' | Where-Object { $_ })
            if ((($new | Sort-Object) -join ',') -eq (($cur | Sort-Object) -join ',')) { return }
            Set-DUMonitorUrl -Url $new -ConfigPath $ui.TxtConfig.Text -Confirm:$false
            if ([System.Windows.MessageBox]::Show("Monitoring.Urls gespeichert:`n$(if ($new) { $new -join "`n" } else { '(leer)' })`n`nJetzt neu prüfen?", 'Zertifikate', 'YesNo', 'Question', 'Yes') -eq 'Yes') { Start-CertCheck } } }
        @{ Label = 'Auch gültige anzeigen an/aus'; Icon = 0xE71C; NoMenu = $true; Act = { param($s) $script:certOnlyIssues = -not $script:certOnlyIssues; 'reload' } }
        @{ Label = 'Neu prüfen'; Icon = 0xE72C; NoMenu = $true; Act = { param($s) Start-CertCheck } }
    ) 'Geprüft werden automatisch: alle aktiven Server aus dem AD (Computerzertifikate per WinRM), alle Geräte mit HTTPS-Weboberfläche aus dem letzten Netzwerkscan und die Adressen aus Monitoring.Urls (Knopf "Adressen (Monitoring.Urls) …", hier bearbeitbar). Zeilen "Übersicht" zeigen je Quelle, was geprüft wurde bzw. warum nicht. Rot = abgelaufen oder < 30 Tage, Gelb = < 60 Tage; gültige sind ausgeblendet. Nur lesen.' { param($r)
        if ($r.Speicher -eq 'Übersicht') { "$($r.Quelle) - $($r.Name)`n$($r.Empfehlung)" }
        else { "$($r.Quelle) - $($r.Name) ($($r.Ampel))`nAussteller: $($r.Aussteller)`nGültig bis: $($r.Ablauf) ($($r.Tage) Tage)`nArt: $($r.Speicher)$(if ($r.Zweck) { "`nZweck: $($r.Zweck)" })$(if ($r.Vorlage) { "`nVorlage: $($r.Vorlage)" })`nFingerabdruck: $($r.Fingerabdruck)$(if ($r.Empfehlung) { "`nEmpfehlung: $($r.Empfehlung)" })$(if ($r.Doku) { "`nLink: $($r.Doku)" })" } }
}
function Start-BackupCheck {
    Start-Detached -Command 'Get-DUBackupHealth' -Params @{ ConfigPath = $ui.TxtConfig.Text } -Label 'Prüfe Datensicherung der Server (WinRM: Windows Server-Sicherung, Veeam, Schattenkopien) …' -OnDone { param($out) if (-not $script:lastDetachedError) { $script:bkRows = @($out | Where-Object { $_.Ampel }); Show-BackupGrid } }
}
function Show-BackupGrid {
    Show-ActionGrid 'Datensicherung der Server' { @($script:bkRows) } @('@Ampel=Status', 'Computer', 'Pruefung=Prüfung', 'Wert=Ergebnis') @(
        @{ Label = 'Anleitung öffnen'; Icon = 0xE897; NeedSel = $true; Default = $true; When = { param($s) [bool]@($s)[0].Doku }; Act = { param($s) Start-Process @($s)[0].Doku } }
        @{ Label = 'Sicherungscomputer …'; Icon = 0xE977; NoMenu = $true; Act = { param($s)
            $cur = ''; try { $cur = [string](Import-DUConfig -Path $ui.TxtConfig.Text).Monitoring.BackupHost } catch { }
            $v = Show-Input "Nur nötig, wenn virtuelle Server nicht von ihrem Hyper-V-Host gesichert werden, zum Beispiel bei VMware.`n`nName des Windows-Computers, auf dem die Sicherungssoftware (z. B. ActiveImage Protector) läuft. Er muss in der Domäne und per WinRM erreichbar sein. Leer = Hyper-V-Host automatisch.`n`nGespeichert in der Konfiguration ($($ui.TxtConfig.Text)), vorher Sicherung." 'Sicherungscomputer der virtuellen Server' $cur
            if ($null -eq $v) { return }
            $v = ([string]$v).Trim(); if ($v -eq $cur) { return }
            if ($v -and $v -notmatch '^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$') { [void][System.Windows.MessageBox]::Show("Kein gültiger Computername: $v", 'Datensicherung', 'OK', 'Warning'); return }
            Set-DUConfigValue -Section Monitoring -Key BackupHost -Value $v -Comment 'Computer mit der Sicherungssoftware für virtuelle Server' -ConfigPath $ui.TxtConfig.Text -Confirm:$false
            Start-BackupCheck } }
        @{ Label = 'Feiertage …'; Icon = 0xE787; NoMenu = $true; Act = { param($s)
            $all = 'DE BW BY BE BB HB HH HE MV NI NW RP SL SN ST SH TH' -split ' '
            $cur = 'NW'; try { $m = (Import-DUConfig -Path $ui.TxtConfig.Text).Monitoring; if ($m -and $m.ContainsKey('HolidayRegion')) { $cur = [string]$m.HolidayRegion } } catch { }
            $v = Show-Input "Wochenenden und Feiertage zählen beim Alter der Sicherung nicht mit. Welche Feiertage gelten?`n`nBundesland als Kürzel: $(($all | Select-Object -Skip 1) -join ' ')`nDE = nur bundesweite Feiertage`n`nWeitere freie Tage (Brückentage, Betriebsferien) stehen in der Konfiguration unter Monitoring.FreeDays.`n`nGespeichert in der Konfiguration ($($ui.TxtConfig.Text)), vorher Sicherung." 'Feiertage für die Datensicherung' $cur
            $v = ([string]$v).Trim().ToUpper(); if (-not $v -or $v -eq $cur) { return }
            if ($v -notin $all) { [void][System.Windows.MessageBox]::Show("Unbekanntes Kürzel: $v", 'Datensicherung', 'OK', 'Warning'); return }
            Set-DUConfigValue -Section Monitoring -Key HolidayRegion -Value $v -Comment 'Bundesland für Feiertage, DE = nur bundesweite' -ConfigPath $ui.TxtConfig.Text -Confirm:$false
            Start-BackupCheck } }
        @{ Label = 'Neu prüfen'; Icon = 0xE72C; NoMenu = $true; Act = { param($s) Start-BackupCheck } }
    ) 'Nur lesen. Rot = letzte erfolgreiche Sicherung älter als 26 Stunden (Wochenenden und Feiertage zählen nicht mit), letzter Lauf fehlgeschlagen oder keine Sicherung erkannt. Virtuelle Server ohne eigene Sicherung werden über ihren Hyper-V-Host bewertet (Zeile "Sicherung über den Host"); Info heißt: Der Host sichert, ob dieser Server enthalten ist, bitte dort einmal nachsehen. Schattenkopien (Vorgängerversionen) sind hilfreich, ersetzen aber keine Sicherung. Andere Sicherungsprogramme werden erkannt, ihr Ergebnis bitte in deren Konsole prüfen. Tipp: Wiederherstellung regelmäßig testen.' { param($r)
        "$($r.Computer) - $($r.Pruefung) ($($r.Ampel))`nErgebnis: $($r.Wert)$(if ($r.Empfehlung) { "`nEmpfehlung: $($r.Empfehlung)" })$(if ($r.Doku) { "`nLink: $($r.Doku)" })" }
}
function Start-MonReport {
    $send = [System.Windows.MessageBox]::Show("Überwachungsbericht (Updates, Zertifikate, Datensicherung) wird erstellt.`n`nZusätzlich per Mail/Teams versenden (Einstellungen Reporting/Notify)?", 'Überwachungsbericht', 'YesNo', 'Question', 'No') -eq 'Yes'
    $p = @{ ConfigPath = $ui.TxtConfig.Text }; if ($send) { $p.Send = $true }
    Start-Detached -Command 'Export-DUMonitorReport' -Params $p -Label 'Erstelle Überwachungsbericht …' -OnDone { param($out) $f = @($out | Where-Object { $_.FullName })[0]; if ($f) { $h = Join-Path $f.FullName 'Ueberwachung.html'; if (Test-Path $h) { Start-Process $h } } }
}
$ui.MnuVulnOverview.Add_Click({ try { Start-VulnOverview } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuCerts.Add_Click({ try { Start-CertCheck } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuBackup.Add_Click({ try { Start-BackupCheck } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
# AD-Kopie (v5.10)
function Start-AdBackup {
    Start-Detached -Command 'Get-DUAdBackup' -Params @{} -Label 'AD-Kopie: Stand der Domänencontroller …' -OnDone { param($out) if ($script:lastDetachedError) { return }
        $script:adbRows = @($out | Where-Object { $_.Computer } | ForEach-Object { [pscustomobject]@{ Ampel = $(if (-not $_.Ok -or $_.Ergebnis -match 'fehlgeschlagen') { 'Gelb' } elseif ($_.Ergebnis -like 'Ziel *') { 'Grün' } else { 'Info' }); Computer = $_.Computer; Ergebnis = $_.Ergebnis; Ziel = [string]$_.Ziel; Tage = [int]$_.Tage; Anzahl = [int]$_.Anzahl } })
        Show-ActionGrid 'AD-Kopie der Domänencontroller' { @($script:adbRows) } @('@Ampel=Status', 'Computer', 'Ergebnis') @(
            @{ Label = 'Einrichten …'; Icon = 0xE74E; NeedSel = $true; Act = { param($s)
                $cur = @($s)[0]; $pc = [string]$cur.Computer
                $v = Show-Input "Wohin auf ${pc}?`n`nLokaler Ordner, z. B. D:\AD-Sicherung (wird als AD-Sicherung$ nur für Administratoren freigegeben), oder Freigabe, z. B. \\SERVER01\AD-Sicherung (das Computerkonto $pc$ braucht dort Vollzugriff).`n`nLeer = bisheriges Ziel, beim ersten Mal ein zweites Laufwerk, sonst C:." 'AD-Kopie: Ziel' ([string]$cur.Ziel)
                if ($null -eq $v) { return }
                $t = Show-Input 'Alle wie viele Tage eine neue Kopie (1 bis 14)? Schlägt eine fehl, folgt am nächsten Tag der nächste Versuch.' 'AD-Kopie: Abstand' $(if ($cur.Tage) { [string]$cur.Tage } else { '7' })
                if (-not $t) { return }
                if ($t -notmatch '^\d{1,2}$' -or [int]$t -lt 1 -or [int]$t -gt 14) { [System.Windows.MessageBox]::Show('Bitte eine Zahl von 1 bis 14 eingeben.', 'AD-Kopie') | Out-Null; return }
                $k = Show-Input 'Wie viele Kopien behalten (2 bis 60)? Ältere werden nach jeder neuen Kopie gelöscht.' 'AD-Kopie: Anzahl' $(if ($cur.Anzahl) { [string]$cur.Anzahl } else { '8' })
                if (-not $k) { return }
                if ($k -notmatch '^\d{1,2}$' -or [int]$k -lt 2 -or [int]$k -gt 60) { [System.Windows.MessageBox]::Show('Bitte eine Zahl von 2 bis 60 eingeben.', 'AD-Kopie') | Out-Null; return }
                if ([System.Windows.MessageBox]::Show("${pc}: alle $t Tage eine AD-Kopie nach $(if ($v.Trim()) { $v.Trim() } else { 'dem vorgeschlagenen Ziel' })?`n`nDie letzten $k Kopien bleiben, ältere werden gelöscht. Die erste entsteht sofort. Sie enthalten die Kennwort-Hashes der Domäne, Zugriff haben nur Administratoren.", 'AD-Kopie einrichten', 'YesNo', 'Warning', 'No') -ne 'Yes') { return }
                Start-AdBackupChange @{ ComputerName = $pc; Path = $v.Trim(); Days = [int]$t; Keep = [int]$k } 'richte die AD-Kopie ein und lege die erste an' } }
            @{ Label = 'Jetzt kopieren'; Icon = 0xE768; NeedSel = $true; Act = { param($s) Start-AdBackupChange @{ ComputerName = [string]@($s)[0].Computer; Now = $true } 'lege eine AD-Kopie an' } }
            @{ Label = 'Zurückholen …'; Icon = 0xE7A7; NeedSel = $true; Act = { param($s) Start-AdRestore ([string]@($s)[0].Computer) } }
            @{ Label = 'Entfernen …'; Icon = 0xE74D; NeedSel = $true; Act = { param($s) $pc = [string]@($s)[0].Computer
                if ([System.Windows.MessageBox]::Show("${pc}: Aufgabe der AD-Kopie entfernen?`n`nVorhandene Kopien bleiben liegen.", 'AD-Kopie', 'YesNo', 'Question', 'No') -eq 'Yes') { Start-AdBackupChange @{ ComputerName = $pc; Remove = $true } 'entferne die Aufgabe der AD-Kopie' } } }
            @{ Label = 'Neu prüfen'; Icon = 0xE72C; NoMenu = $true; Act = { param($s) Start-AdBackup } }
        ) 'Zusätzliche Kopie von AD-Datenbank, SYSVOL, Gruppenrichtlinien und DNS-Zonen. Ein Domänencontroller genügt. Mit "Zurückholen" kommen einzelne Gruppenrichtlinien, DNS-Einträge, Benutzer, Gruppen, OUs und Anmeldeskripte wieder. Ersetzt keine Abbildsicherung: Fallen alle Domänencontroller aus, hilft nur diese.' { param($r) "$($r.Computer)`n$($r.Ergebnis)" } }
}
function Start-AdBackupChange([hashtable]$P, [string]$Text) {
    $P.Confirm = $false
    Start-Detached -Command 'Set-DUAdBackup' -Params $P -Label "$($P.ComputerName): $Text (dauert einige Minuten) …" -OnDone { param($out)
        $r = @($out | Where-Object { $_.Ergebnis })[0]
        if ($r) { [System.Windows.MessageBox]::Show("$($r.Computer): $($r.Ergebnis)", 'AD-Kopie', 'OK', $(if ($r.Ok) { 'Information' } else { 'Error' })) | Out-Null } }
}
# Zurückholen (v5.11): Kopie wählen, vergleichen, auswählen, Vorschau bestätigen
function Start-AdRestore([string]$Dc = '') {
    $p = @{}; if ($Dc) { $p.ComputerName = $Dc }
    $script:adrDc = $Dc
    Start-Detached -Command 'Get-DUAdBackupCopy' -Params $p -Label 'AD-Kopie: vorhandene Kopien …' -OnDone { param($out)
        if ($script:lastDetachedError) { [System.Windows.MessageBox]::Show([string]$script:lastDetachedError, 'AD-Kopie') | Out-Null; return }
        $script:adrCopies = @($out | Where-Object { $_.Kopie })
        if (-not $script:adrCopies.Count) { [System.Windows.MessageBox]::Show('Keine Kopien gefunden. Bitte zuerst eine AD-Kopie einrichten.', 'AD-Kopie') | Out-Null; return }
        Show-ActionGrid 'AD-Kopie: Was zurückholen?' { @($script:adrCopies) } @('Zeit', 'Kopie', 'Gruppenrichtlinien', 'DnsZonen=DNS-Zonen', 'MB', 'Ordner') @(
            @{ Label = 'Gruppenrichtlinien …'; Icon = 0xE7C3; NeedSel = $true; Act = { param($s) Start-AdRestoreCompare ([string]@($s)[0].Kopie) 'Gpo' } }
            @{ Label = 'DNS …'; Icon = 0xE968; NeedSel = $true; Act = { param($s) Start-AdRestoreCompare ([string]@($s)[0].Kopie) 'Dns' } }
            @{ Label = 'Benutzer, Gruppen, Computer, OUs …'; Icon = 0xE716; NeedSel = $true; Act = { param($s) Start-AdRestoreCompare ([string]@($s)[0].Kopie) 'Objekt' } }
            @{ Label = 'Anmeldeskripte …'; Icon = 0xE756; NeedSel = $true; Act = { param($s) Start-AdRestoreCompare ([string]@($s)[0].Kopie) 'Skript' } }
        ) 'Kopie anklicken und wählen, was mit dem heutigen Stand verglichen wird. Der Vergleich ändert nichts. Sind alle Domänencontroller ausgefallen, hilft nur deren Abbild- oder Systemstatus-Sicherung.' }
}
function Start-AdRestoreCompare([string]$Copy, [string]$Area) {
    $script:adrCopy = $Copy; $script:adrArea = $Area; $p = @{ Copy = $Copy; Area = $Area }; if ($script:adrDc) { $p.ComputerName = $script:adrDc }
    Start-Detached -Command 'Get-DUAdBackupItem' -Params $p -Label "AD-Kopie: vergleiche $Copy mit heute (kann einige Minuten dauern) …" -OnDone { param($out)
        if ($script:lastDetachedError) { [System.Windows.MessageBox]::Show([string]$script:lastDetachedError, 'AD-Kopie') | Out-Null; return }
        $script:adrRows = @($out | Where-Object { $_.Schluessel })
        if (-not $script:adrRows.Count) { [System.Windows.MessageBox]::Show("Kein Unterschied zwischen $($script:adrCopy) und heute.", 'AD-Kopie', 'OK', 'Information') | Out-Null; return }
        Show-ActionGrid "Unterschiede zu $($script:adrCopy)" { @($script:adrRows) } @('Art', 'Name', 'Zustand', 'Details') @(
            @{ Label = 'Zurückholen …'; Icon = 0xE7A7; NeedSel = $true; Act = { param($s) $sel = @($s | Where-Object { $_.Machbar })
                if (-not $sel.Count) { [System.Windows.MessageBox]::Show('Das geht nur von Hand, siehe Details.', 'AD-Kopie') | Out-Null; return }
                $t = (@($sel | Select-Object -First 15 | ForEach-Object { "- $($_.Art) $($_.Name) ($($_.Zustand)): $($_.Details)" }) -join "`n") + $(if ($sel.Count -gt 15) { "`n… und $($sel.Count - 15) weitere" })
                if ([System.Windows.MessageBox]::Show("Vorschau, das wird auf den Stand der Kopie gebracht:`n`n$t`n`nJetzt zurückholen?", 'AD-Kopie: zurückholen', 'YesNo', 'Warning', 'No') -ne 'Yes') { return }
                $p = @{ Copy = $script:adrCopy; Area = $script:adrArea; Item = @($sel | ForEach-Object { [string]$_.Schluessel }); Confirm = $false }; if ($script:adrDc) { $p.ComputerName = $script:adrDc }
                Start-Detached -Command 'Restore-DUAdBackupItem' -Params $p -Label "AD-Kopie: hole $($sel.Count) Einträge zurück …" -OnDone { param($out)
                    if ($script:lastDetachedError) { [System.Windows.MessageBox]::Show([string]$script:lastDetachedError, 'AD-Kopie', 'OK', 'Error') | Out-Null; return }
                    $r = @($out | Where-Object { $_.Schluessel }); $bad = @($r | Where-Object { -not $_.Ok })
                    [System.Windows.MessageBox]::Show(((@($r | Select-Object -First 20 | ForEach-Object { "$(if ($_.Ok) { 'OK' } else { 'FEHLER' }): $($_.Art) $($_.Name): $($_.Ergebnis)" }) -join "`n`n") + "`n`nAlles steht auch im Protokoll."), 'AD-Kopie: Ergebnis', 'OK', $(if ($bad.Count) { 'Warning' } else { 'Information' })) | Out-Null } } }
        ) 'Zeilen markieren (mehrere mit Strg) und "Zurückholen" wählen. Davor kommt eine Vorschau mit Rückfrage. Der bisherige Stand wird auf dem Domänencontroller in C:\ProgramData\WinDomainToolkit-ADVorher abgelegt.' { param($r) "$($r.Art) $($r.Name): $($r.Zustand)`n$($r.Details)" } }
}
$ui.MnuAdRestore.Add_Click({ try { Start-AdRestore } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuAdBackup.Add_Click({ try { Start-AdBackup } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuMonReport.Add_Click({ try { Start-MonReport } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
# ------------------------------ Loganalyse (v5.7) ------------------------------
function Get-LogTargets {
    if ($script:IsLokal) { return , @($env:COMPUTERNAME) }
    $t = @(Get-SelectedClients | ForEach-Object Target)
    if ($t) { return , $t }
    if ([System.Windows.MessageBox]::Show("Keine Computer angehakt.`n`nEreignisprotokolle aller Computer aus dem AD auswerten (Arbeitsstationen und Server)? Das kann je nach Anzahl einige Minuten dauern.", 'Loganalyse', 'YesNo', 'Question', 'No') -ne 'Yes') { return $null }
    , @()
}
function Start-LogAnalysis {
    $t = Get-LogTargets; if ($null -eq $t) { return }
    $days = Show-Input "Zeitraum in Tagen (1-90):" 'Loganalyse' '7'
    if (-not $days) { return }
    if ($days -notmatch '^\d+$' -or [int]$days -lt 1 -or [int]$days -gt 90) { [System.Windows.MessageBox]::Show('Bitte eine Zahl von 1 bis 90 eingeben.', 'Loganalyse') | Out-Null; return }
    $p = @{ ConfigPath = $ui.TxtConfig.Text; Days = [int]$days }; if ($t) { $p.ComputerName = $t }
    Start-Detached -Command 'Get-DULogAnalysis' -Params $p -Label "Loganalyse läuft ($(if ($t) { "$(@($t).Count) Computer" } else { 'alle Computer' }), $days Tage) …" -OnDone { param($out) if (-not $script:lastDetachedError) { $script:logRows = @($out | Where-Object { $_.Ampel }); Show-LogGrid } }
}
function Show-LogGrid {
    Show-ActionGrid 'Loganalyse: Ereignisprotokolle' { @($script:logRows) } @('@Ampel=Status', 'Computer', 'Bereich', 'Pruefung=Prüfung', 'Anzahl', 'Zeitraum', 'Details') @(
        @{ Label = 'Ereignisse anzeigen'; Icon = 0xE8A5; NeedSel = $true; Default = $true; When = { param($s) [string]@($s)[0].Id -match '^L(0[1-9]|[1-8]\d)$' }; Act = { param($s) $r = @($s)[0]; Start-LogSearchRun @{ ComputerName = @([string]$r.Computer); Rule = [string]$r.Id; Hours = 720; MaxEvents = 300 } "$($r.Computer): $($r.Pruefung)" } }
        @{ Label = 'Anleitung öffnen'; Icon = 0xE897; NeedSel = $true; When = { param($s) [bool]@($s)[0].Doku }; Act = { param($s) Start-Process @($s)[0].Doku } }
        @{ Label = 'Bericht (HTML/CSV)'; Icon = 0xE8A5; NoMenu = $true; Act = { param($s) Start-LogReport } }
        @{ Label = 'Neu prüfen'; Icon = 0xE72C; NoMenu = $true; Act = { param($s) Start-LogAnalysis } }
    ) 'Nur lesen. Je Computer eine Zusammenfassung, darunter jede Regel mit Treffern (Rot/Gelb ab den Schwellen in LogAnalysis.Thresholds, Info = nur zur Kenntnis), PowerShell-Skripte des Toolkits (L89) und von Windows (L88), Dienste von Ninite (L87), häufige Fehler ohne eigene Regel (L99), zu kleine Protokolle (L90), Angriffe aus dem Internet (E..) und DHCP-Server (D..). "Ereignisse anzeigen" listet die Ereignisse hinter einer Zeile.' { param($r)
        "$($r.Computer) - $($r.Pruefung) ($($r.Ampel), $($r.Id))`nAnzahl: $($r.Anzahl)  Zeitraum: $($r.Zeitraum)$(if ($r.Details) { "`nDetails: $($r.Details)" })$(if ($r.Beispiel) { "`nBeispiel: $($r.Beispiel)" })$(if ($r.Empfehlung) { "`nEmpfehlung: $($r.Empfehlung)" })$(if ($r.Doku) { "`nLink: $($r.Doku)" })" }
}
function Start-LogSearchRun([hashtable]$P, [string]$What) {
    Start-Detached -Command 'Search-DUEventLog' -Params $P -Label "Suche Ereignisse ($What) …" -OnDone { param($out) if (-not $script:lastDetachedError) { $script:logSearchRows = @($out | Where-Object { $_ }); Show-ActionGrid 'Ereignisse' { @($script:logSearchRows) } @('Computer', 'Zeit', 'Ebene', 'Protokoll', 'Quelle', 'Id', 'Meldung') @() "Neueste zuerst. Zeile anklicken zeigt die ganze Meldung unten." { param($r) "$($r.Computer)  $($r.Zeit)  $($r.Ebene)`n$($r.Protokoll) / $($r.Quelle) / Ereignis $($r.Id)`n`n$($r.Meldung)" } } }
}
function Start-LogSearch {
    $def = if ($script:IsLokal) { $env:COMPUTERNAME } else { (@(Get-SelectedClients | ForEach-Object Target) -join ', ') }
    $pc = if ($script:IsLokal) { $env:COMPUTERNAME } else { Show-Input "Computer (mehrere mit Komma):" 'Ereignisse suchen' $def }
    if (-not $pc) { return }
    $logs = Show-Input "Protokolle (mit Komma), z. B. System, Application, Security, Microsoft-Windows-Windows Defender/Operational:" 'Ereignisse suchen' 'System, Application'
    if (-not $logs) { return }
    $q = Show-Input "Suchbegriff (Text in Meldung oder Quelle) oder Ereignis-Id(s) mit Komma, z. B. 4625, 4740.`nLeer = alle Fehler und kritischen Ereignisse." 'Ereignisse suchen' ''
    if ($null -eq $q) { return }
    $h = Show-Input "Zeitraum in Stunden (1-720):" 'Ereignisse suchen' '24'
    if (-not $h -or $h -notmatch '^\d+$' -or [int]$h -lt 1 -or [int]$h -gt 720) { return }
    $p = @{ ComputerName = @($pc -split '\s*,\s*' | Where-Object { $_ }); LogName = @($logs -split '\s*,\s*' | Where-Object { $_ }); Hours = [int]$h; MaxEvents = 500 }
    if ($q -match '^\s*\d+(\s*,\s*\d+)*\s*$') { $p.Id = @($q -split '\s*,\s*' | Where-Object { $_ } | ForEach-Object { [int]$_ }) }
    elseif ($q) { $p.Text = $q.Trim() } else { $p.Level = @('Kritisch', 'Fehler') }
    Start-LogSearchRun $p "$($p.ComputerName.Count) Computer, $h Std."
}
function Start-LogReport {
    Start-Detached -Command 'Export-DULogAnalysisReport' -Params @{ Cached = $true; ConfigPath = $ui.TxtConfig.Text } -Label 'Erstelle Bericht Loganalyse …' -OnDone {
        param($out) $f = @($out | Where-Object { $_.FullName })[0]; if ($f) { $h = Join-Path $f.FullName 'Loganalyse.html'; if (Test-Path $h) { Start-Process $h } } }
}
# ------------------------------ Angriffsprüfung und DHCP-Server (v5.9) ------------------------------
$exposureDetail = { param($r) "$($r.Computer) - $($r.Pruefung) ($($r.Ampel), $($r.Id))$(if ($r.Details) { "`n$($r.Details)" })$(if ($r.Empfehlung) { "`nEmpfehlung: $($r.Empfehlung)" })" }
function Start-IntrusionCheck {
    if ($script:IsLokal) { $t = @($env:COMPUTERNAME) } else {
        $t = @(Get-SelectedClients | ForEach-Object Target)
        if (-not $t -and [System.Windows.MessageBox]::Show("Keine Computer angehakt.`n`nAlle Computer aus dem AD prüfen? Das kann je nach Anzahl einige Minuten dauern.", 'Angriffsprüfung', 'YesNo', 'Question', 'No') -ne 'Yes') { return }
    }
    $days = Show-Input 'Zeitraum in Tagen (1-90):' 'Angriffsprüfung' '30'
    if (-not $days) { return }
    if ($days -notmatch '^\d+$' -or [int]$days -lt 1 -or [int]$days -gt 90) { [System.Windows.MessageBox]::Show('Bitte eine Zahl von 1 bis 90 eingeben.', 'Angriffsprüfung') | Out-Null; return }
    $p = @{ ConfigPath = $ui.TxtConfig.Text; Days = [int]$days }; if ($t) { $p.ComputerName = $t }
    Start-Detached -Command 'Get-DUIntrusionCheck' -Params $p -Label "Angriffsprüfung läuft ($(if ($t) { "$($t.Count) Computer" } else { 'alle Computer' }), $days Tage) …" -OnDone { param($out) if ($script:lastDetachedError) { return }
        $script:intrusionRows = @($out | Where-Object { $_.Ampel })
        Show-ActionGrid 'Angriffsprüfung: Zugriffe aus dem Internet' { @($script:intrusionRows) } @('@Ampel=Status', 'Computer', 'Bereich', 'Pruefung=Prüfung', 'Details') @(
            @{ Label = 'Neu prüfen'; Icon = 0xE72C; NoMenu = $true; Act = { param($s) Start-IntrusionCheck } }
        ) 'Nur lesen. Anmeldungen und Fehlversuche von öffentlichen Adressen, was seither angelegt wurde und was von außen erreichbar ist. „Nichts gefunden“ gilt nur, soweit das Protokoll zurückreicht. Eigene öffentliche Adressen in LogAnalysis.KnownAddresses eintragen. Rot und Gelb stehen auch in Loganalyse und Sicherheitsampel.' $exposureDetail }
}
function Start-DhcpDnsCheck {
    Start-Detached -Command 'Get-DUDhcpDnsCheck' -Params @{ ConfigPath = $ui.TxtConfig.Text } -Label 'Prüfe die DHCP-Server (Anmeldedaten für das DNS) …' -OnDone { param($out) if ($script:lastDetachedError) { return }
        $script:dhcpDnsRows = @($out | Where-Object { $_.Ampel })
        if (-not $script:dhcpDnsRows) { [System.Windows.MessageBox]::Show('Keinen DHCP-Server auf den Servern der Domäne gefunden.', 'DHCP-Server und DNS') | Out-Null; return }
        Show-ActionGrid 'DHCP-Server: Anmeldedaten für das DNS' { @($script:dhcpDnsRows) } @('@Ampel=Status', 'Computer', 'Pruefung=Prüfung', 'Details') @(
            @{ Label = 'Dienstkonto einrichten …'; Icon = 0xE77B; NeedSel = $true; Act = { param($s) Start-DhcpDnsSwitch ([string]@($s)[0].Computer) $false } }
            @{ Label = 'Umstellung zurücknehmen …'; Icon = 0xE7A7; NeedSel = $true; Act = { param($s) Start-DhcpDnsSwitch ([string]@($s)[0].Computer) $true } }
            @{ Label = 'Neu prüfen'; Icon = 0xE72C; NoMenu = $true; Act = { param($s) Start-DhcpDnsCheck } }
        ) 'Trägt der DHCP-Server Namen mit einem Konto im DNS ein, dessen Kennwort nicht mehr stimmt, zählt Windows laufend Fehlanmeldungen, das Konto wird gesperrt und Namen im DNS veralten. „Dienstkonto einrichten“ legt ein eigenes einfaches Konto an.' $exposureDetail }
}
function Start-DhcpDnsSwitch([string]$Pc, [bool]$Undo) {
    if (@($script:dhcpDnsRows | Where-Object { $_.Computer -eq $Pc -and $_.Id -eq 'D99' })) { [System.Windows.MessageBox]::Show("$Pc war nicht erreichbar.", 'DHCP-Server und DNS') | Out-Null; return }
    $msg = if ($Undo) { "${Pc}: Anmeldedaten im DHCP-Server, Rechte und Konto svc-dhcp-dns entfernen?`n`nDer DHCP-Server trägt Namen danach mit dem Computerkonto des Servers ein. Das frühere Konto wird nicht wieder eingetragen, sein Kennwort ist nicht bekannt." }
           else { "${Pc}: eigenes Konto für das DNS einrichten?`n`n- Neues Konto svc-dhcp-dns, nur Domänen-Benutzer. Das Kennwort wird ausgewürfelt, nie angezeigt und nirgends gespeichert.`n- Der DHCP-Server (und ein Ausfallpartner) trägt Namen im DNS künftig damit ein.`n- Das Konto bekommt Rechte an den dynamischen DNS-Einträgen des bisherigen Kontos.`n`nAdressen und Geräte bleiben unberührt. Das bisherige Kennwort lässt sich nicht auslesen, der Rückweg entfernt die Anmeldedaten ganz." }
    if ([System.Windows.MessageBox]::Show($msg, 'DHCP-Server und DNS', 'YesNo', 'Warning', 'No') -ne 'Yes') { return }
    $p = @{ ComputerName = $Pc; Confirm = $false }; if ($Undo) { $p.Undo = $true }
    Start-Detached -Command 'Set-DUDhcpDnsAccount' -Params $p -Label "DHCP-Server ${Pc}: $(if ($Undo) { 'nehme das Dienstkonto zurück' } else { 'richte das Dienstkonto ein' }) (dauert gut eine Minute) …" -OnDone { param($out)
        $r = @($out | Where-Object { $_.Ergebnis })[0]
        if ($r) { [System.Windows.MessageBox]::Show("$($r.Computer): $($r.Ergebnis)`n`n$($r.Verlauf)", 'DHCP-Server und DNS', 'OK', $(if ($r.Ok) { 'Information' } else { 'Error' })) | Out-Null } }
}
$ui.MnuIntrusion.Add_Click({ try { Start-IntrusionCheck } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuDhcpDns.Add_Click({ try { Start-DhcpDnsCheck } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuLogAnalysis.Add_Click({ try { Start-LogAnalysis } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuLogLast.Add_Click({ try { $script:logRows = @(Get-DULogAnalysis -Cached -ConfigPath $ui.TxtConfig.Text); Show-LogGrid } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuLogSearch.Add_Click({ try { Start-LogSearch } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuLogReport.Add_Click({ try { Start-LogReport } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
# ------------------------------ Freigaben: Funktionsupdates und Hauptversionen (v5.1) ------------------------------
function Get-ApprovalScopeGui([string]$Title, [string]$Default = '') {
    # Bereich abfragen: leer = alle, sonst Ringnamen und/oder Computer (Komma)
    $rings = @()
    try { $rings = @((Import-DUConfig -Path $ui.TxtConfig.Text).Rings.List | ForEach-Object { [string]$_.Name } | Where-Object { $_ }) } catch { }
    $v = Show-Input "Für welche Computer?`n`nleer = alle Computer`nRing(e): $(if ($rings) { $rings -join ', ' } else { '(keine Ringe konfiguriert)' })`noder Computernamen`n`nMehrere mit Komma, z. B.: Pilot  oder  PC01, PC02" $Title $Default
    if ($null -eq $v) { return $null }
    $tok = @($v -split '\s*[,;]\s*' | Where-Object { $_ })
    @{ Ring = @($tok | Where-Object { $rings -contains $_ }); ComputerName = @($tok | Where-Object { $rings -notcontains $_ }) }
}
function Read-ApprovalDateGui([string]$Prompt, [string]$Title, [string]$Default) {
    $v = Show-Input $Prompt $Title $Default
    if ($null -eq $v) { return $false }
    $v = $v.Trim(); if (-not $v) { return '' }
    foreach ($fmt in 'dd.MM.yyyy', 'd.M.yyyy', 'yyyy-MM-dd') { try { return [datetime]::ParseExact($v, $fmt, $null) } catch { } }
    [System.Windows.MessageBox]::Show("Datum '$v' nicht erkannt (TT.MM.JJJJ).", 'Freigaben') | Out-Null; $false
}
function Get-ApprovalRowsGui {
    $cfgPath = $ui.TxtConfig.Text
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($r in @(Get-DUApprovalRequest -ConfigPath $cfgPath)) {
        $amp = if ($r.Status -eq 'Freigabe nötig') { 'Gelb' } elseif ($r.Status -like 'Gesperrt*') { 'Rot' } elseif ($r.Status -like 'Zurückgestellt*') { 'Info' } else { 'Grün' }
        $rows.Add([pscustomobject]@{ Ampel = $amp; Art = 'Anfrage'; Typ = $r.Typ; Type = $r.Type; Id = $r.Id; Version = $r.Version; Gilt = $r.Status; Bereich = "$($r.Anzahl) Computer warten"
            Computer = $r.Computer; Key = ''; Name = $r.Name; VonVersion = $r.VonVersion; Link = $r.Link })
    }
    foreach ($a in @(Get-DUApproval -ConfigPath $cfgPath)) {
        $amp = switch ($a.Effective) { 'Approved' { 'Grün' } 'Blocked' { 'Rot' } default { 'Info' } }
        $rows.Add([pscustomobject]@{ Ampel = $amp; Art = 'Freigabe'; Typ = $a.Typ; Type = $a.Type; Id = $a.Id; Version = $a.Version; Gilt = $a.Gilt; Bereich = $a.Bereich
            Computer = (@($a.Computers) -join ', '); Key = $a.Key; Name = $(if ($a.Reason) { "Grund: $($a.Reason)" } else { '' }); VonVersion = ''
            Link = $(if ($a.Type -eq 'FeatureUpdate') { 'https://learn.microsoft.com/windows/release-health/windows11-release-information' } else { '' }); By = $a.By; At = $a.At })
    }
    $rows
}
function Set-ApprovalGui([object[]]$Sel, [string]$Status) {
    $s = @($Sel)[0]
    $type = if ($s) { $s.Type } else { $null }; $id = if ($s) { $s.Id } else { '' }; $ver = if ($s) { $s.Version } else { '' }
    if (-not $type) {
        $t = Show-Input "Was soll freigegeben werden?`n`nW = Windows-Funktionsupdate (z. B. Windows 11 26H2)`nP = neue Hauptversion eines winget-Pakets" 'Neue Freigabe' 'W'
        if (-not $t) { return }
        $type = if ($t.Trim().ToUpper() -eq 'P') { 'Winget' } else { 'FeatureUpdate' }
    }
    if ($type -eq 'FeatureUpdate') {
        if (-not $id) { $id = 'Windows 11' }
        $sug = @(); try { $sug = @(Get-DUFeatureVersionSuggestion -Config (Import-DUConfig -Path $ui.TxtConfig.Text)) } catch { }
        $ver = Show-Input "Windows-Version (Format 26H2):`n`nVorschläge: $($sug -join ', ')`n`nVersionen und Supportende: Microsoft Windows 11 release information (Knopf 'Microsoft-Versionsinfo')." "${id}: Version" $(if ($ver) { $ver } elseif ($sug) { $sug[0] } else { '' })
        if (-not $ver) { return }
    }
    else {
        $id = Show-Input 'winget-Paket-Id (Wildcards erlaubt, z. B. 7zip.7zip):' 'winget-Paket' $id; if (-not $id) { return }
        $ver = Show-Input "Neue Hauptversion von $id (Zahl, z. B. 25)`noder * = jede neue Hauptversion dieses Pakets:" 'Hauptversion' $(if ($ver) { $ver } else { '*' }); if (-not $ver) { return }
    }
    $scope = Get-ApprovalScopeGui "$id $ver" ''
    if ($null -eq $scope) { return }
    $from = ''
    if ($Status -eq 'Approved') {
        $from = Read-ApprovalDateGui "Genehmigt ab (TT.MM.JJJJ)`nleer = sofort" 'Genehmigen' ''
        if ($from -is [bool]) { return }
    }
    elseif ($Status -eq 'Deferred') {
        $from = Read-ApprovalDateGui "Zurückstellen bis (TT.MM.JJJJ)`nAb diesem Tag gilt die Freigabe automatisch.`nleer = ohne Datum (bis Sie genehmigen)" 'Zurückstellen' ((Get-Date).AddDays(30).ToString('dd.MM.yyyy'))
        if ($from -is [bool]) { return }
    }
    $reason = Show-Input 'Grund / Notiz (optional):' 'Freigabe' ''
    if ($null -eq $reason) { return }
    $statusText = @{ Approved = 'Genehmigen'; Deferred = 'Zurückstellen'; Blocked = 'Sperren' }[$Status]
    $scopeText = @(@($scope.Ring | ForEach-Object { "Ring $_" }) + @($scope.ComputerName)) -join ', '
    $msg = "$statusText`: $id $ver`nFür: $(if ($scopeText) { $scopeText } else { 'alle Computer' })$(if ($from) { "`nDatum: $($from.ToString('dd.MM.yyyy'))" })"
    if ($type -eq 'FeatureUpdate' -and $Status -eq 'Approved') { $msg += "`n`nDie Clients erhalten beim nächsten Lauf die Zielversion $ver und installieren das Funktionsupdate. Danach ist ein Neustart nötig (Neustart-Einstellung des Laufs)." }
    if ([System.Windows.MessageBox]::Show($msg, 'Freigabe speichern', 'YesNo', 'Question', 'No') -ne 'Yes') { return }
    $p = @{ Type = $type; Id = $id; Version = $ver; Status = $Status; ConfigPath = $ui.TxtConfig.Text; Confirm = $false }
    if ($from) { $p.From = $from }
    if ($scope.Ring) { $p.Ring = $scope.Ring }
    if ($scope.ComputerName) { $p.ComputerName = $scope.ComputerName }
    if ($reason) { $p.Reason = $reason }
    Set-DUApproval @p
    Add-Log "Freigabe gespeichert: $statusText $id $ver ($(if ($scopeText) { $scopeText } else { 'alle Computer' }))"
    'reload'
}
function Show-ApprovalGrid {
    Show-ActionGrid 'Freigaben: Windows-Funktionsupdates und neue Hauptversionen' { @(Get-ApprovalRowsGui) } @('@Ampel=Stand', 'Art', 'Typ', 'Id=Produkt / Paket', 'Version', 'Gilt=Status', 'Bereich=Für', 'Computer') @(
        @{ Label = 'Genehmigen …'; Icon = 0xE8FB; IconColor = '#2E7D32'; Default = $true; Act = { param($s) Set-ApprovalGui $s 'Approved' } }
        @{ Label = 'Zurückstellen …'; Icon = 0xE823; Act = { param($s) Set-ApprovalGui $s 'Deferred' } }
        @{ Label = 'Sperren …'; Icon = 0xE72E; Act = { param($s) Set-ApprovalGui $s 'Blocked' } }
        @{ Label = 'Freigabe entfernen'; Icon = 0xE74D; NeedSel = $true; When = { param($s) [bool]@($s | Where-Object { $_.Key }) }; Act = { param($s)
            $k = @($s | Where-Object { $_.Key }); if (-not $k) { return }
            if ([System.Windows.MessageBox]::Show("$($k.Count) Freigabe(n) entfernen?`n$(($k | ForEach-Object { "$($_.Id) $($_.Version) ($($_.Bereich))" }) -join "`n")`n`nDanach gilt wieder: Freigabe nötig. Eine Zielversion, die schon installiert ist, wird nicht zurückgenommen.", 'Freigabe entfernen', 'YesNo', 'Question', 'No') -ne 'Yes') { return }
            Remove-DUApproval -Key @($k.Key) -ConfigPath $ui.TxtConfig.Text -Confirm:$false; 'reload' } }
        @{ Label = 'Betroffene in der Hauptliste anhaken'; Icon = 0xE73A; NeedSel = $true; When = { param($s) [bool]@($s | Where-Object { $_.Art -eq 'Anfrage' -or $_.Computer }) }; Act = { param($s)
            $names = @($s | ForEach-Object { ([string]$_.Computer) -split '\s*,\s*' } | Where-Object { $_ } | ForEach-Object { $_.ToUpper() } | Sort-Object -Unique)
            $n = 0; foreach ($c in @($clients)) { $short = ([string]$c.Name -split '\.')[0].ToUpper(); if ($names -contains $short) { $c.Selected = $true; $n++ } }
            try { $ui.GridClients.Items.Refresh() } catch { }
            Add-Log "Freigaben: $n Computer in der Hauptliste angehakt ($($names -join ', '))." } }
        @{ Label = 'Windows-Version je Computer …'; Icon = 0xE7F8; NoMenu = $true; Act = { param($s) Show-WindowsVersionGrid } }
        @{ Label = 'Microsoft-Versionsinfo'; Icon = 0xE897; NoMenu = $true; Act = { param($s) Start-Process 'https://learn.microsoft.com/windows/release-health/windows11-release-information' } }
    ) 'Windows-Funktionsupdates (z. B. Windows 11 26H2) und neue Hauptversionen von winget-Paketen (z. B. 7-Zip 24 auf 25) werden nur nach Freigabe installiert. Ohne Freigabe bleibt jeder PC auf seiner Windows-Version (Richtlinie Zielversion, FeatureUpdates.Manage), auch wenn Windows Update im Hintergrund selbst sucht. Deshalb erscheint eine neue Windows-Version meist nicht als Anfrage: Mit "Genehmigen …" ohne markierte Zeile die Version eintragen, am besten zuerst für den Ring Pilot. Zurückgestellt = ab dem Datum automatisch genehmigt. Gesperrt hat Vorrang. Browser und Laufzeiten mit ständig neuer Hauptversion sind ausgenommen (Winget.MajorUpgradeExemptIds). Anfragen stammen aus dem letzten Lauf je Computer (30 Tage).' { param($r)
        if ($r.Art -eq 'Anfrage') { "$($r.Typ): $($r.Id) $($r.Version)$(if ($r.Name -and $r.Name -ne $r.Id) { " ($($r.Name))" })$(if ($r.VonVersion) { "`nInstalliert: $($r.VonVersion)" })`nStatus: $($r.Gilt)`nWartende Computer: $($r.Computer)$(if ($r.Link) { "`nLink: $($r.Link)" })" }
        else { "Freigabe $($r.Typ): $($r.Id) $($r.Version)`nStatus: $($r.Gilt)`nFür: $($r.Bereich)$(if ($r.Name) { "`n$($r.Name)" })`nEingetragen: $($r.At) von $($r.By)$(if ($r.Link) { "`nLink: $($r.Link)" })" } }
}
function Show-WindowsVersionGrid {
    Show-ActionGrid 'Windows-Version je Computer' { @(Get-DUWindowsVersionStatus -ConfigPath $ui.TxtConfig.Text) } @('Computer', 'Version=Windows-Version', 'Ziel=Zielversion', 'Status', 'Build', 'OS=Betriebssystem', 'Lauf=letzter Lauf') @(
        @{ Label = 'Microsoft-Versionsinfo (Supportende)'; Icon = 0xE897; NoMenu = $true; Act = { param($s) Start-Process 'https://learn.microsoft.com/windows/release-health/windows11-release-information' } }
    ) 'Stand aus dem letzten Lauf je Computer (Worker ab 3.6.0, 60 Tage). Zielversion = vom Toolkit gesetzte Richtlinie TargetReleaseVersion: gleich der aktuellen Version = Version wird gehalten; höher = Funktionsupdate ist freigegeben und wird beim nächsten Lauf installiert. Supportende der Versionen: Knopf oben.'
}
$ui.MnuApprovals.Add_Click({ try { Show-ApprovalGrid } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
# ------------------------------ Inaktive Konten, Freigaben, Monatsbericht (v4.8) ------------------------------
function Start-InactiveCheck([switch]$DisabledByTool) {
    $p = @{ ConfigPath = $ui.TxtConfig.Text }; if ($DisabledByTool) { $p.DisabledByTool = $true }
    Start-Detached -Command 'Get-DUInactiveAccount' -Params $p -Label 'Suche inaktive Konten im AD (nur lesen) …' -OnDone { param($out) if (-not $script:lastDetachedError) { $script:inRows = @($out | Where-Object { $_.Name }); $script:inMode = [bool]($script:inRows | Where-Object { $_.Vorschlag -eq 'Reaktivieren möglich' }); Show-InactiveGrid } }
}
function Show-InactiveGrid {
    if (-not $script:inRows) { [System.Windows.MessageBox]::Show('Keine Konten gefunden.', 'Inaktive Konten') | Out-Null; return }
    $title = if ($script:inMode) { 'Von DomainUpdate deaktivierte Konten' } else { "Inaktive Konten - Vorschlagsliste ($(@($script:inRows).Count))" }
    Show-ActionGrid $title { @($script:inRows) } @('@Ampel=Status', 'Vorschlag', 'Typ', 'Name', 'LetzteAnmeldung=Letzte Anmeldung', 'TageInaktiv=Tage', 'Ort') @(
        @{ Label = 'Ausgewählte deaktivieren …'; Icon = 0xE8F8; NeedSel = $true; Danger = $true; When = { param($s) -not $script:inMode }; Act = { param($s, $c)
            $sel = @($s); $chk = @($sel | Where-Object { $_.Vorschlag -ne 'Deaktivieren' })
            $txt = "Diese $($sel.Count) Konto/Konten werden deaktiviert (nicht gelöscht):`n$((@($sel | Select-Object -First 25 | ForEach-Object { "  $($_.Typ) $($_.Name) - letzte Anmeldung $($_.LetzteAnmeldung)" })) -join "`n")$(if ($sel.Count -gt 25) { "`n  …" })`n`nVermerk in der Beschreibung, Reaktivieren jederzeit möglich."
            if ($chk) { $txt += "`n`nACHTUNG - zum Prüfen markiert:`n$((@($chk | ForEach-Object { "  $($_.Name): $($_.Hinweis)" })) -join "`n")" }
            if (-not (Confirm-Change $txt 'Inaktive Konten deaktivieren')) { return }
            if ($chk -and [System.Windows.MessageBox]::Show("Wirklich auch die $($chk.Count) zum Prüfen markierten Konten deaktivieren?`n(Dienst-, System-, Cluster- oder Serverkonten können Anwendungen stören.)", 'Inaktive Konten', 'YesNo', 'Warning', 'No') -ne 'Yes') { $sel = @($sel | Where-Object { $_.Vorschlag -eq 'Deaktivieren' }); if (-not $sel) { return } }
            $window.Cursor = 'Wait'
            try { $r = @(Disable-DUInactiveAccount -DistinguishedName @($sel | ForEach-Object Dn) -ConfigPath $ui.TxtConfig.Text -Confirm:$false) } finally { $window.Cursor = $null }
            Show-TableWindow 'Inaktive Konten: Ergebnis' $r @('Dn', 'Ergebnis', 'Sicherung')
            $dns = @($r | Where-Object { $_.Ergebnis -like 'deaktiviert*' } | ForEach-Object Dn); $script:inRows = @($script:inRows | Where-Object { $dns -notcontains $_.Dn }); 'reload' } }
        @{ Label = 'Ausgewählte reaktivieren …'; Icon = 0xE8FB; NeedSel = $true; When = { param($s) $script:inMode }; Act = { param($s)
            $sel = @($s)
            $back = [System.Windows.MessageBox]::Show("$($sel.Count) Konto/Konten reaktivieren:`n$((@($sel | ForEach-Object Name)) -join ', ')`n`nZusätzlich in die ursprüngliche OU zurückverschieben (falls verschoben)?`nJa = reaktivieren + zurück, Nein = nur reaktivieren, Abbrechen = nichts", 'Konten reaktivieren', 'YesNoCancel', 'Question', 'Cancel')
            if ($back -eq 'Cancel') { return }
            $window.Cursor = 'Wait'
            try { $r = @(Enable-DUInactiveAccount -DistinguishedName @($sel | ForEach-Object Dn) -MoveBack:($back -eq 'Yes') -ConfigPath $ui.TxtConfig.Text -Confirm:$false) } finally { $window.Cursor = $null }
            Show-TableWindow 'Reaktivieren: Ergebnis' $r @('Dn', 'Ergebnis')
            $dns = @($r | Where-Object { $_.Ergebnis -like 'reaktiviert*' } | ForEach-Object Dn); $script:inRows = @($script:inRows | Where-Object { $dns -notcontains $_.Dn }); 'reload' } }
        @{ Label = 'Anleitung (Microsoft)'; Icon = 0xE897; NeedSel = $true; When = { param($s) [bool]@($s)[0].Doku }; Act = { param($s) Start-Process @($s)[0].Doku } }
        @{ Label = 'Nur Vorschlag "Deaktivieren" markieren'; Icon = 0xE73A; NoMenu = $true; When = { param($s) -not $script:inMode }; Act = { param($s, $c) try { $g = $c.AGrid; $g.SelectedItems.Clear(); foreach ($it in @($g.Items)) { if ($it.Vorschlag -eq 'Deaktivieren') { [void]$g.SelectedItems.Add($it) } } } catch { Add-Log "Markieren: $($_.Exception.Message)" } } }
        @{ Label = 'Von DomainUpdate deaktivierte anzeigen'; Icon = 0xE81C; NoMenu = $true; Act = { param($s) Start-InactiveCheck -DisabledByTool } }
        @{ Label = 'Neu suchen'; Icon = 0xE72C; NoMenu = $true; Act = { param($s) Start-InactiveCheck } }
    ) 'Nur ein Vorschlag - DomainUpdate deaktiviert nie selbstständig. Konten markieren (Strg/Umschalt für mehrere) und "Ausgewählte deaktivieren": Rückfrage, Sicherung, Vermerk in der Beschreibung, optional Verschieben nach AdHealth.DisabledOu. Eingebaute Konten und Domänencontroller erscheinen nie. "Prüfen" = Dienst-/System-/Cluster-/Serverkonto. Zeitraum und Ausnahmen: AdHealth.StaleDays / AdHealth.Exclude.' { param($r)
        "$($r.Typ) $($r.Name)$(if ($r.Anzeigename) { " ($($r.Anzeigename))" }) - Vorschlag: $($r.Vorschlag)`nLetzte Anmeldung: $($r.LetzteAnmeldung)$(if ($null -ne $r.TageInaktiv) { " ($($r.TageInaktiv) Tage)" }), angelegt: $($r.Erstellt)`nOrt: $($r.Ort)$(if ($r.Beschreibung) { "`nBeschreibung: $($r.Beschreibung)" })$(if ($r.Hinweis) { "`nHinweis: $($r.Hinweis)" })$(if ($r.Doku) { "`nLink: $($r.Doku)" })" }
}
function Start-ShareCheck {
    Start-Detached -Command 'Get-DUShareAccess' -Params @{ ConfigPath = $ui.TxtConfig.Text } -Label 'Prüfe Freigaben- und NTFS-Rechte aller Server (WinRM, nur lesen) …' -OnDone { param($out) if (-not $script:lastDetachedError) { $script:shRows = @($out | Where-Object { $_.Ampel }); Show-ShareGrid } }
}
function Show-ShareGrid {
    if ($null -eq $script:shOnlyIssues) { $script:shOnlyIssues = $true }
    Show-ActionGrid 'Freigaben-Rechte' { @($script:shRows | Where-Object { -not $script:shOnlyIssues -or $_.Ampel -ne 'Grün' }) } @('@Ampel=Status', 'Server', 'Freigabe', 'Pruefung=Prüfung', 'Wert=Ergebnis') @(
        @{ Label = 'Fertiges Skript anzeigen'; Icon = 0xE943; NeedSel = $true; Default = $true; When = { param($s) [bool]@($s)[0].Skript }; Act = { param($s) $r = @($s)[0]; Show-ScriptWindow "Freigabe $($r.Freigabe) auf $($r.Server) - Skript" $r.Skript "Freigabe_$($r.Server)_$(([string]$r.Freigabe) -replace '[^\w]', '_').ps1" } }
        @{ Label = 'Anleitung (Microsoft)'; Icon = 0xE897; NeedSel = $true; When = { param($s) [bool]@($s)[0].Doku }; Act = { param($s) Start-Process @($s)[0].Doku } }
        @{ Label = 'Ordner öffnen'; Icon = 0xE838; NeedSel = $true; When = { param($s) [string]@($s)[0].Freigabe -ne '-' }; Act = { param($s) Start-Process explorer.exe -ArgumentList "\\$(@($s)[0].Server)\$(@($s)[0].Freigabe)" } }
        @{ Label = 'Auch unauffällige anzeigen an/aus'; Icon = 0xE71C; NoMenu = $true; Act = { param($s) $script:shOnlyIssues = -not $script:shOnlyIssues; 'reload' } }
        @{ Label = 'Neu prüfen'; Icon = 0xE72C; NoMenu = $true; Act = { param($s) Start-ShareCheck } }
    ) 'Geprüft wird der Stamm jeder Freigabe (Freigabe- UND NTFS-Rechte = wirksames Recht). Rot = Jeder/Anonym/Gäste können ändern oder löschen, Gelb = alle Domänenbenutzer können ändern/löschen oder haben Vollzugriff. Nur lesen - zu jedem Fund gibt es ein fertiges Skript (mit Sicherung der Rechte) zum Prüfen und Ausführen. Gewollte Austausch-Freigaben: AdHealth.ShareExclude.' { param($r)
        "\\$($r.Server)\$($r.Freigabe) - $($r.Pruefung) ($($r.Ampel))`nPfad: $($r.Pfad)`nErgebnis: $($r.Wert)$(if ($r.Empfehlung) { "`nEmpfehlung: $($r.Empfehlung)" })$(if ($r.Doku) { "`nLink: $($r.Doku)" })" }
}
function Start-SecMonthly {
    $send = [System.Windows.MessageBox]::Show("Der Sicherheitsbericht prüft AD-Hygiene, inaktive Konten, Freigaben, offene Updates, Zertifikate und Datensicherung neu und übernimmt die letzten Geräte-/Drucker-/Netzwerkprüfungen. Das dauert einige Minuten. Es wird nichts geändert.`n`nZusätzlich per Mail/Teams versenden?", 'Sicherheitsbericht', 'YesNoCancel', 'Question', 'No')
    if ($send -eq 'Cancel') { return }
    $p = @{ ConfigPath = $ui.TxtConfig.Text }; if ($send -eq 'Yes') { $p.Send = $true }
    Start-Detached -Command 'Export-DUMonthlySecurityReport' -Params $p -Label 'Erstelle Sicherheitsbericht (alle Bereiche) …' -OnDone { param($out) $f = @($out | Where-Object { $_.FullName })[0]; if ($f) { $h = Join-Path $f.FullName 'Sicherheitsbericht.html'; if (Test-Path $h) { Start-Process $h } } }
}
function Set-SecScheduleGui {
    $cfg = Get-Config
    $task = try { Get-ScheduledTask -TaskName 'DomainUpdate-Sicherheitsbericht' -TaskPath '\DomainUpdate\' -ErrorAction Stop } catch { $null }
    if ($task) {
        $a = [System.Windows.MessageBox]::Show("Der monatliche Sicherheitsbericht ist eingerichtet.`n`nJa = neu einrichten`nNein = entfernen`nAbbrechen = nichts ändern", 'Sicherheitsbericht', 'YesNoCancel', 'Question', 'Cancel')
        if ($a -eq 'Cancel') { return }
        if ($a -eq 'No') { Unregister-DUSecurityReportSchedule -Confirm:$false; Add-Log 'Monatlicher Sicherheitsbericht entfernt.'; return }
    }
    $day = Show-Input 'An welchem Tag im Monat? (1-28)' 'Monatlicher Sicherheitsbericht' '1'; if (-not $day) { return }
    $time = Show-Input 'Uhrzeit (HH:mm):' 'Monatlicher Sicherheitsbericht' '07:00'; if (-not $time) { return }
    $mail = Show-Input "Empfänger (mehrere mit Komma). Leer = Reporting.MailTo aus der Konfiguration.`nMailserver: $(if ($cfg.Reporting.SmtpServer) { $cfg.Reporting.SmtpServer } else { 'NICHT konfiguriert (Reporting.SmtpServer)' })" 'Monatlicher Sicherheitsbericht' (@($cfg.Reporting.MailTo) -join ', ')
    $g = Show-Input "Unter welchem Konto?`n`ngMSA-Konto eintragen (z. B. CONTOSO\gmsa-update`$), oder leer lassen und OK: dann wird nach Benutzer und Kennwort gefragt (Adminrechte auf den Servern, Leserechte im AD)." 'Monatlicher Sicherheitsbericht' ''
    $p = @{ DayOfMonth = [int]$day; Time = $time.Trim(); ConfigPath = $ui.TxtConfig.Text; Confirm = $false }
    if ($mail) { $p.MailTo = @($mail -split '\s*,\s*' | Where-Object { $_ }) }
    if ($g) { $p.GmsaAccount = $g.Trim() } else { $cred = Get-Credential -Message 'Konto für den monatlichen Sicherheitsbericht'; if (-not $cred) { return }; $p.Credential = $cred }
    if ([System.Windows.MessageBox]::Show("Sicherheitsbericht monatlich am $day. um $time erstellen und $(if ($p.MailTo) { "an $($p.MailTo -join ', ')" } else { 'an Reporting.MailTo' }) senden?", 'Monatlicher Sicherheitsbericht', 'YesNo', 'Question', 'No') -ne 'Yes') { return }
    Start-Detached -Command 'Register-DUSecurityReportSchedule' -Params $p -Label 'Richte monatlichen Sicherheitsbericht ein …'
}
$ui.MnuAbout.Add_Click({ try {
    $man = @{}; try { $man = Import-PowerShellDataFile (Join-Path $scriptDir 'DomainUpdate\DomainUpdate.psd1') } catch { }
    $pd = if ($man.PrivateData -and $man.PrivateData.PSData) { $man.PrivateData.PSData } else { @{} }
    $x = [xml]@"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Über WinDomain Toolkit" Width="460" SizeToContent="Height" WindowStartupLocation="CenterOwner" ResizeMode="NoResize" FontFamily="Segoe UI" FontSize="13">
  <StackPanel Margin="16">
    <TextBlock Name="AName" FontSize="18" FontWeight="Bold"/>
    <TextBlock Name="AText" TextWrapping="Wrap" Margin="0,8,0,8"/>
    <TextBlock Name="ALinks" TextWrapping="Wrap"/>
    <WrapPanel HorizontalAlignment="Right" Margin="0,12,0,0"><Button Name="AOk" Content="Schließen" Padding="14,3" IsDefault="True" IsCancel="True"/></WrapPanel>
  </StackPanel>
</Window>
"@
    $w = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $x)); $w.Owner = $window
    $w.FindName('AName').Text = "$((Get-DUEdition).Name) v$guiVersion"
    $lines = @("Autor: $($man.Author)"); if ($script:IsLokal) { $lines += "Einzelplatz-Edition, Basis: Modul DomainUpdate v$((Get-DUEdition).BaseVersion)" }; if ($man.CompanyName -and $man.CompanyName -ne $man.Author) { $lines += "Firma: $($man.CompanyName)" }
    if ($pd.Contact) { $lines += "Kontakt: $($pd.Contact)" }
    if ($man.Copyright) { $lines += $man.Copyright }; $lines += 'Freie Nutzung ohne Gewähr'
    $w.FindName('AText').Text = ($lines -join "`n")
    $tb = $w.FindName('ALinks')
    foreach ($u in @($pd.Website, $pd.ProjectUri, $pd.LicenseUri) | Where-Object { $_ }) {
        $h = New-Object System.Windows.Documents.Hyperlink((New-Object System.Windows.Documents.Run($u))); $h.Tag = $u
        $h.Add_Click({ try { Start-Process $this.Tag } catch { } }); $tb.Inlines.Add($h); $tb.Inlines.Add((New-Object System.Windows.Documents.LineBreak))
    }
    $w.FindName('AOk').Add_Click({ $this.Tag.Close() }); $w.FindName('AOk').Tag = $w
    [void]$w.ShowDialog()
} catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuMenuMap.Add_Click({ try {
    $rows = @(
        [pscustomobject]@{ Menü = 'Computer'; Aufgaben = 'Rechner hinzufügen, Erreichbarkeit, Neustart/Herunterfahren, Aufwecken, Systemdetails'; Ordner = 'Neustart\, Dokumentation\' }
        [pscustomobject]@{ Menü = 'Updates und Software'; Aufgaben = 'Offene Updates nach Dringlichkeit (KEV/EPSS), Freigaben (Funktionsupdates, Hauptversionen), Verlauf, sperren/deinstallieren, Software, Treiber/BIOS'; Ordner = 'Updates\, Software\, Geraete-Hygiene\Treiber-BIOS.cmd' }
        [pscustomobject]@{ Menü = 'Benutzer'; Aufgaben = 'Benutzer und Gruppen, löschen, inaktive Konten, persönliche Laufwerke, Ordnerumleitung'; Ordner = 'Benutzer\' }
        [pscustomobject]@{ Menü = 'Richtlinien'; Aufgaben = 'GPOs, Kennwort, Laufwerke, Druckerzuweisungen, Sicherheitsvorlagen, GPO-Sicherungen'; Ordner = 'Richtlinien\' }
        [pscustomobject]@{ Menü = 'Drucker'; Aufgaben = 'Drucker verwalten, Bericht, Druckerhygiene'; Ordner = 'Drucker\' }
        [pscustomobject]@{ Menü = 'Netzwerk'; Aufgaben = 'Netzwerkplan, Netzwerk & Domäne erfassen/Doku, Netzwerkgeräte und Fernwartung'; Ordner = 'Dokumentation\, Geraete-Hygiene\Netzwerkgeraete-Pruefung.cmd' }
        [pscustomobject]@{ Menü = 'Prüfen und Überwachen'; Aufgaben = 'AD-Hygiene, Geräte-Hygiene, Sicherheitsampel, Freigaben, Zertifikate, Datensicherung, Loganalyse (Ereignisprotokolle), Monatsbericht'; Ordner = 'AD-Hygiene\, Geraete-Hygiene\, Ueberwachung\ (Loganalyse.cmd)' }
        [pscustomobject]@{ Menü = 'Sicherheit'; Aufgaben = 'LAPS (WS_Admin), gMSA, Skripte signieren, WinRM über HTTPS'; Ordner = 'Geraete-Hygiene\LAPS-Einrichten.cmd, Einrichtung\' }
        [pscustomobject]@{ Menü = 'Einrichtung'; Aufgaben = 'Worker, WinRM, Server-Cache, RSAT, Rechner außerhalb der Domäne, Notfall-Einrichtung'; Ordner = 'Einrichtung\, Tools\' }
        [pscustomobject]@{ Menü = 'Hilfe'; Aufgaben = 'Nach neuer Version suchen (GitHub), nach Genehmigung installieren, letzte Aktualisierung rückgängig machen'; Ordner = 'Tool-Aktualisieren.cmd' }
    )
    Show-TableWindow 'Wo finde ich was? Menüs und CMD-Ordner' $rows @('Menü', 'Aufgaben', 'Ordner')
} catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuInactive.Add_Click({ try { Start-InactiveCheck } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuShares.Add_Click({ try { Start-ShareCheck } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuSecMonthly.Add_Click({ try { Start-SecMonthly } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuSecSchedule.Add_Click({ try { Set-SecScheduleGui } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuNetDev.Add_Click({ try { Start-NetDevCheck $false { param($out) if (-not $script:lastDetachedError) { Show-NetDevGrid } } } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuNetDevLast.Add_Click({ try { Show-NetDevGrid } catch { Add-Log "FEHLER: $(Get-ErrText $_)"; [System.Windows.MessageBox]::Show($_.Exception.Message, 'Netzwerkgeräte') | Out-Null } })
$ui.MnuNetDevReport.Add_Click({ try { Start-NetDevReport } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuDrivers.Add_Click({ try { Start-DriverCheck } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuLocalAdmin.Add_Click({ try { New-LocalAdminGui } catch { Add-Log "FEHLER: $(Get-ErrText $_)"; [System.Windows.MessageBox]::Show($_.Exception.Message, 'Lokales Admin-Konto', 'OK', 'Error') | Out-Null } })


# =============================================================================
# Netzwerkplan (v4.1): Internet > Gateways > Netze > Geräte, Klick = Details/Weboberfläche, Rechtsklick = Fernzugriff
# =============================================================================
function Show-NetworkMap {
    $doc = try { Get-DUDomainDoc -Cached -ConfigPath $ui.TxtConfig.Text } catch { $null }
    if (-not $doc -or -not @($doc.Network).Count) {
        $q = if ($script:IsLokal) { "Für den Netzwerkplan wird das Netz dieses Computers gescannt (Ping, Namen, MAC-Hersteller, offene Standard-Ports, SNMP nur lesend). Es wird nichts geändert und nirgends angemeldet.`n`nJetzt scannen (dauert einige Minuten)? Der Plan öffnet sich danach." } else { "Für den Netzwerkplan wird eine Erfassung mit Netzwerkscan benötigt.`n`nJetzt erfassen (dauert einige Minuten)? Der Plan öffnet sich danach." }
        if ([System.Windows.MessageBox]::Show($q, 'Netzwerkplan', 'YesNo', 'Question', 'Yes') -eq 'Yes') { Start-NetMapScan }
        return
    }
    $x = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="Netzwerkplan" Height="820" Width="1400" WindowStartupLocation="CenterOwner" FontFamily="Segoe UI" FontSize="13" Background="#F4F6F9">
  <DockPanel Margin="8">
    <WrapPanel DockPanel.Dock="Top" Margin="0,0,0,6">
      <Button Name="NLive" Content="Erreichbarkeit jetzt prüfen" Padding="10,3" Margin="0,0,6,0"/>
      <Button Name="NScan" Content="Neu erfassen (Netzwerkscan)" Padding="10,3" Margin="0,0,6,0"/>
      <Button Name="NExport" Content="Als HTML/PDF speichern" Padding="10,3" Margin="0,0,12,0"/>
      <TextBlock Text="Suche:" VerticalAlignment="Center" Margin="0,0,6,0"/>
      <TextBox Name="NFilter" Width="200" Padding="3"/>
      <CheckBox Name="NOnlyNew" Content="nur neue/unbekannte" VerticalAlignment="Center" Margin="12,0,18,0"/>
      <Button Name="NFit" Content="Einpassen" Padding="10,3" Margin="0,0,4,0" ToolTip="ganzen Plan an das Fenster anpassen"/>
      <Button Name="NZoomOut" Content=" − " Padding="6,3" Margin="0,0,4,0" ToolTip="verkleinern (Strg + Mausrad)"/>
      <Button Name="NZoomIn" Content=" + " Padding="6,3" Margin="0,0,4,0" ToolTip="vergrößern (Strg + Mausrad)"/>
      <Button Name="N100" Content="100 %" Padding="8,3" Margin="0,0,6,0"/>
      <TextBlock Name="NZoomTxt" VerticalAlignment="Center" Foreground="#555" Width="50"/>
    </WrapPanel>
    <TextBlock Name="NInfo" DockPanel.Dock="Top" Foreground="#555" Margin="0,0,0,6" TextWrapping="Wrap"/>
    <ScrollViewer Name="NScroll" HorizontalScrollBarVisibility="Auto" VerticalScrollBarVisibility="Auto"><StackPanel Name="NPanel" Margin="0,0,0,20" HorizontalAlignment="Left"/></ScrollViewer>
  </DockPanel>
</Window>
'@
    $m = New-DUWindow $x
    $m.Doc = $doc; $m.Live = @{}; $m.Scale = 1.0; $m.AutoFit = $true; $m.Grids = @()
    # Fenstergröße an den Bildschirm anpassen, Plan per LayoutTransform zoomen
    $wa = [System.Windows.SystemParameters]::WorkArea; $m.Window.Width = [math]::Round($wa.Width * 0.94); $m.Window.Height = [math]::Round($wa.Height * 0.92)
    $m.Zoom = New-Object System.Windows.Media.ScaleTransform(1.0, 1.0); $m.NPanel.LayoutTransform = $m.Zoom
    $m.Known = @(try { Get-DUKnownDevice -ConfigPath $ui.TxtConfig.Text } catch { })
    $m.Topo = Get-DUNetworkTopology -Doc $doc -Known $m.Known
    $script:nm = $m
    # gemeinsames Kontextmenü für alle Geräte (Gerät unter der Maus in $script:nmCur)
    $cm = New-Object System.Windows.Controls.ContextMenu
    $mk = { param($h, $ic, $act) $mi = New-Object System.Windows.Controls.MenuItem; $mi.Header = $h; $mi.Icon = (New-MenuGlyph $ic '#2B579A' 14); $mi.Tag = $act; $mi.Add_Click({ try { & $this.Tag $script:nmCur } catch { Add-Log "FEHLER: $($_.Exception.Message)" } }); $mi }
    $m.MiDetail = & $mk 'Systemdetails' 0xE7F8 { param($d) Show-SystemDetail $(if ($d.Self) { $env:COMPUTERNAME } elseif ($d.Fqdn) { $d.Fqdn } else { $d.IP }) }
    $m.MiWeb = & $mk 'Weboberfläche öffnen' 0xE774 { param($d) $u = @(([string]$d.WebUrl) -split '\s+' | Where-Object { $_ })[0]; if ($u) { Start-Process $u } }
    $m.MiCopy = & $mk 'IP-Adresse kopieren' 0xE8C8 { param($d) [System.Windows.Clipboard]::SetText([string]$d.IP) }
    $m.MiOk = & $mk 'Gerät als bekannt freigeben …' 0xE73E { param($d)
        $k = if ($d.Mac -and $d.Mac -notmatch '^(00-){5}00$') { 'MAC:' + ([string]$d.Mac).ToUpper() } else { 'IP:' + $d.IP }
        $note = Show-Input "Gerät $($d.IP) $($d.Name) $($d.Vendor)`nals bekannt freigeben (keine Meldung mehr als unbekannt).`n`nNotiz (z. B. 'Drucker Empfang'):" 'Gerät freigeben' ([string]$d.Note); if ($null -eq $note -or $note -eq '' -and [System.Windows.MessageBox]::Show('Ohne Notiz freigeben?', 'Gerät freigeben', 'YesNo', 'Question', 'Yes') -ne 'Yes') { return }
        Set-DUKnownDevice -Key $k -Approved -Note $note -ConfigPath $ui.TxtConfig.Text
        $n = $script:nm; $n.Known = @(Get-DUKnownDevice -ConfigPath $ui.TxtConfig.Text); $n.Topo = Get-DUNetworkTopology -Doc $n.Doc -Known $n.Known; Update-NetworkMapView }
    $m.MiRemote = New-RemoteMenu { if ($script:nmCur.Fqdn) { [string]$script:nmCur.Fqdn } else { [string]$script:nmCur.IP } } 'Fernzugriff (RDP, C$, PowerShell, Ping …)'
    foreach ($i in $m.MiDetail, $m.MiWeb, $m.MiRemote, $m.MiCopy, $m.MiOk) { [void]$cm.Items.Add($i) }
    $cm.Add_Opened({ $d = $script:nmCur; $n = $script:nm; if (-not $d) { return }
        $n.MiDetail.IsEnabled = ([bool]$d.InAD -or [bool]$d.Self) -and $d.RealCategory -in 'Server', 'Clients'; $n.MiWeb.IsEnabled = [bool]$d.WebUrl; $n.MiOk.IsEnabled = $d.Status -in 'Neu', 'Unbekannt'
        $n.MiRemote.IsEnabled = $d.RealCategory -in 'Server', 'Clients' -or $d.InAD })
    $m.Menu = $cm
    $m.NFilter.Add_TextChanged({ Update-NetworkMapView })
    $m.NOnlyNew.Add_Click({ Update-NetworkMapView })
    $m.NExport.Add_Click({ try { Start-Detached -Command 'Export-DUNetworkMap' -Params @{ Format = @('Html', 'Pdf'); Open = $true; ConfigPath = $ui.TxtConfig.Text } -Label 'Speichere Netzwerkplan (HTML/PDF) …' } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
    $m.NScan.Add_Click({ try { $script:nm.Window.Close(); Start-NetMapScan } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
    if ($script:IsLokal) { $m.NScan.Content = 'Neu scannen'; $m.Window.Title = "Netzwerkplan – $env:COMPUTERNAME" }
    $m.NLive.Add_Click({ try { $n = $script:nm; $n.NLive.IsEnabled = $false; $n.NInfo.Text = 'Prüfe Erreichbarkeit (Ping) …'
        $ips = @(@($n.Topo.Devices | ForEach-Object IP) + @($n.Topo.Gateways | ForEach-Object IP) | Where-Object { $_ })
        Start-Detached -Command 'Test-DUPing' -Params @{ IP = $ips } -OnDone { param($out) $n = $script:nm; if (-not $n) { return }
            foreach ($r in @($out)) { $n.Live[[string]$r.IP] = [bool]$r.Online }; $n.LiveTime = Get-Date; $n.NLive.IsEnabled = $true; Update-NetworkMapView } } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
    $m.NFit.Add_Click({ $script:nm.AutoFit = $true; Set-NetMapLayout -Fit })
    $m.N100.Add_Click({ $script:nm.AutoFit = $false; $script:nm.Scale = 1.0; Set-NetMapLayout })
    $m.NZoomIn.Add_Click({ Set-NetMapZoom 1.15 }); $m.NZoomOut.Add_Click({ Set-NetMapZoom (1 / 1.15) })
    $m.NScroll.Add_PreviewMouseWheel({ param($s, $e) if ([System.Windows.Input.Keyboard]::Modifiers -band [System.Windows.Input.ModifierKeys]::Control) { Set-NetMapZoom $(if ($e.Delta -gt 0) { 1.1 } else { 1 / 1.1 }); $e.Handled = $true } })
    $m.Window.Add_ContentRendered({ Set-NetMapLayout -Fit })
    $m.Window.Add_SizeChanged({ $n = $script:nm; if ($n) { if ($n.AutoFit) { Set-NetMapLayout -Fit } else { Set-NetMapLayout } } })
    Update-NetworkMapView
    [void]$m.Window.ShowDialog()
    $script:nm = $null
}
function Start-NetMapScan {
    # Erfassung im Hintergrund, danach Plan öffnen. Lokal-Update-Tool: nur Netzwerkscan ohne AD (Get-DUDomainDoc erkennt die Edition)
    $lbl = if ($script:IsLokal) { 'Netzwerk wird gescannt (dauert einige Minuten) …' } else { 'Netzwerk & Domäne wird erfasst (mit Netzwerkscan) …' }
    Start-Detached -Command 'Get-DUDomainDoc' -Params @{ ConfigPath = $ui.TxtConfig.Text } -Label $lbl -OnDone { param($out) if (-not $script:lastDetachedError) { if (-not $script:IsLokal) { try { Import-DdDoc } catch { } }; Show-NetworkMap } }
}
function Set-NetMapZoom([double]$Factor) {
    $m = $script:nm; if (-not $m) { return }
    $m.AutoFit = $false; $m.Scale = [math]::Min(2.5, [math]::Max(0.4, $m.Scale * $Factor)); Set-NetMapLayout
}
function Set-NetMapLayout([switch]$Fit) {
    # Plan an die Fensterbreite anpassen: Breite = sichtbare Breite / Zoom, Spaltenzahl je Netz nach Platz; -Fit verkleinert, bis alles sichtbar ist (min. 55 %)
    $m = $script:nm; if (-not $m) { return }
    $sv = $m.NScroll; $vw = $sv.ViewportWidth; $vh = $sv.ViewportHeight
    if ($vw -le 50) { $vw = $sv.ActualWidth - 20; $vh = $sv.ActualHeight }
    if ($vw -le 50) { return }
    if ($Fit) { $m.Scale = 1.0 }
    for ($i = 0; $i -lt 5; $i++) {
        $w = [math]::Floor(($vw - 4) / $m.Scale)
        $m.NPanel.Width = $w
        foreach ($ug in @($m.Grids)) { $ug.Columns = [int][math]::Max(1, [math]::Min([int]$ug.Tag, [math]::Floor(($w - 40) / 220))) }
        $m.Zoom.ScaleX = $m.Scale; $m.Zoom.ScaleY = $m.Scale
        if (-not $Fit) { break }
        $m.Window.UpdateLayout()
        $h = $m.NPanel.ActualHeight * $m.Scale
        if ($h -le $vh -or $m.Scale -le 0.55) { break }
        $new = [math]::Max(0.55, $m.Scale * $vh / $h * 0.98)
        if ([math]::Abs($new - $m.Scale) -lt 0.01) { break }
        $m.Scale = $new
    }
    $m.NZoomTxt.Text = '{0:0} %' -f ($m.Scale * 100)
}
function Get-NetMapState($d) {
    # Anzeige-Status: Live-Ping hat Vorrang, Neu/Unbekannt bleibt markiert
    $live = $script:nm.Live[[string]$d.IP]
    if ($null -ne $live -and -not $live) { return @{ Color = '#9E9E9E'; Text = 'nicht erreichbar (Ping)' } }
    switch ($d.Status) { 'Neu' { @{ Color = '#E65100'; Text = 'NEU seit dem letzten Scan' } } 'Unbekannt' { @{ Color = '#E53935'; Text = $(if ($script:IsLokal) { 'unbekannt (nicht freigegeben)' } else { 'unbekannt (nicht freigegeben, nicht im AD)' }) } }
        'Offline' { if ($live) { @{ Color = '#43A047'; Text = 'wieder erreichbar (Ping)' } } else { @{ Color = '#9E9E9E'; Text = 'beim letzten Scan nicht mehr erreichbar' } } }
        default { @{ Color = '#43A047'; Text = $(if ($live) { 'erreichbar (Ping)' } else { 'erreichbar (beim Scan)' }) } } }
}
function New-NetMapTile($d, [string]$Color, [int]$Glyph) {
    $st = Get-NetMapState $d
    $b = New-Object System.Windows.Controls.Border; $b.Background = $(if ($st.Color -eq '#9E9E9E') { '#EEEEEE' } else { 'White' }); $b.BorderBrush = $Color; $b.BorderThickness = '4,1,1,1'; $b.CornerRadius = 4; $b.Margin = '0,0,0,6'; $b.Padding = '6,3'; $b.Cursor = 'Hand'
    $g = New-Object System.Windows.Controls.Grid
    foreach ($w in 'Auto', '*', 'Auto') { $cd = New-Object System.Windows.Controls.ColumnDefinition; $cd.Width = $(if ($w -eq '*') { New-Object System.Windows.GridLength(1, 'Star') } else { [System.Windows.GridLength]::Auto }); $g.ColumnDefinitions.Add($cd) }
    $ic = New-MenuGlyph $Glyph $Color 18; $ic.VerticalAlignment = 'Center'; $ic.Margin = '0,0,8,0'; [void]$g.Children.Add($ic)
    $sp = New-Object System.Windows.Controls.StackPanel; [System.Windows.Controls.Grid]::SetColumn($sp, 1)
    $t1 = New-Object System.Windows.Controls.TextBlock; $t1.Text = "$(if ($d.Name) { $d.Name } elseif ($d.Vendor) { $d.Vendor } else { $d.Type })$(if ($d.Self) { ' (dieser PC)' })"; $t1.FontWeight = 'SemiBold'; $t1.TextTrimming = 'CharacterEllipsis'
    $t2 = New-Object System.Windows.Controls.TextBlock; $t2.Text = "$($d.IP)$(if ($d.Model) { " · $($d.Model)" } elseif ($d.Vendor -and $d.Name) { " · $($d.Vendor)" })"; $t2.FontSize = 11; $t2.Foreground = '#555'; $t2.TextTrimming = 'CharacterEllipsis'
    [void]$sp.Children.Add($t1); [void]$sp.Children.Add($t2); [void]$g.Children.Add($sp)
    $el = New-Object System.Windows.Shapes.Ellipse; $el.Width = 10; $el.Height = 10; $el.Fill = $st.Color; $el.VerticalAlignment = 'Top'; $el.Margin = '6,3,0,0'; [System.Windows.Controls.Grid]::SetColumn($el, 2); [void]$g.Children.Add($el)
    $b.Child = $g; $b.Tag = $d
    $b.ToolTip = (@("$($d.Name) $($d.IP)", "Art: $($d.Type)", "Status: $($st.Text)", $(if ($d.Vendor) { "Hersteller: $($d.Vendor)" }), $(if ($d.Model) { "Modell: $($d.Model)" }), $(if ($d.Mac) { "MAC: $($d.Mac)" }), $(if ($d.Supplies) { "Verbrauchsmaterial: $($d.Supplies)" }), $(if ($d.Note) { "Notiz: $($d.Note)" }), $(if ($d.Change) { "Änderung: $($d.Change)" }), $(if ($d.Self) { 'dieser Computer' } elseif ($d.InAD) { 'im AD' }), '', 'Klick: Systemdetails bzw. Weboberfläche · rechte Maustaste: Fernzugriff') | Where-Object { $null -ne $_ }) -join "`n"
    $b.ContextMenu = $script:nm.Menu
    $b.Add_PreviewMouseRightButtonDown({ $script:nmCur = $this.Tag })
    $b.Add_MouseLeftButtonUp({ try { $d = $this.Tag; $script:nmCur = $d
        if ($d.Self) { Show-SystemDetail $env:COMPUTERNAME }
        elseif ($d.InAD -and $d.RealCategory -in 'Server', 'Clients') { Show-SystemDetail $(if ($d.Fqdn) { $d.Fqdn } else { $d.IP }) }
        elseif ($d.WebUrl) { $u = @(([string]$d.WebUrl) -split '\s+' | Where-Object { $_ })[0]; Add-Log "Öffne Weboberfläche $u"; Start-Process $u }
        else { [System.Windows.MessageBox]::Show([string]$this.ToolTip, 'Gerät') | Out-Null } } catch { Add-Log "FEHLER: $($_.Exception.Message)" } })
    $b
}
function New-NetMapLine { $r = New-Object System.Windows.Shapes.Rectangle; $r.Width = 2; $r.Height = 16; $r.Fill = '#8899AA'; $r.HorizontalAlignment = 'Center'; $r }
function Update-NetworkMapView {
    $m = $script:nm; if (-not $m) { return }
    $p = $m.NPanel; $p.Children.Clear(); $t = $m.Topo; $m.Grids = @()
    $f = $m.NFilter.Text; $onlyNew = [bool]$m.NOnlyNew.IsChecked
    $match = { param($d) (-not $onlyNew -or $d.Status -in 'Neu', 'Unbekannt') -and (-not $f -or "$($d.Name) $($d.IP) $($d.Vendor) $($d.Type) $($d.Model) $($d.Mac) $($d.Note)" -like "*$f*") }
    $all = @($t.Devices); $vis = @($all | Where-Object { & $match $_ })
    $m.NInfo.Text = "Stand der Erfassung: $(Format-DUDate $t.Created) · $($all.Count) Geräte in $(@($t.Subnets).Count) Netzen$(if ($f -or $onlyNew) { " · angezeigt: $($vis.Count)" })$(if ($m.LiveTime) { " · Erreichbarkeit geprüft $($m.LiveTime.ToString('HH:mm:ss'))" }) · Punkt: grün erreichbar, orange neu, rot unbekannt, grau nicht erreichbar"
    # Internet
    $inet = New-Object System.Windows.Controls.Border; $inet.Background = '#E3F2FD'; $inet.BorderBrush = '#1565C0'; $inet.BorderThickness = 2; $inet.CornerRadius = 22; $inet.Padding = '22,6'; $inet.HorizontalAlignment = 'Center'
    $ip = New-Object System.Windows.Controls.StackPanel; $ip.Orientation = 'Horizontal'; [void]$ip.Children.Add((New-MenuGlyph 0xE753 '#1565C0' 18)); $it = New-Object System.Windows.Controls.TextBlock; $it.Text = '  Internet'; $it.FontSize = 15; $it.FontWeight = 'SemiBold'; $it.Foreground = '#1565C0'; [void]$ip.Children.Add($it); $inet.Child = $ip
    [void]$p.Children.Add($inet)
    if (@($t.Gateways).Count) {
        [void]$p.Children.Add((New-NetMapLine))
        $wp = New-Object System.Windows.Controls.WrapPanel; $wp.HorizontalAlignment = 'Center'
        foreach ($g in @($t.Gateways)) { $d = [pscustomobject]@{ Name = "Gateway $($g.IP)"; Fqdn = ''; IP = $g.IP; Vendor = "$($g.Name) $($g.Vendor)".Trim(); Type = 'Gateway/Router'; Model = $g.Model; Mac = ''; Status = $(if ($g.Status -eq 'Offline') { 'Offline' } else { 'Online' }); InAD = $false; RealCategory = 'Netzwerk'; WebUrl = $g.WebUrl; Note = ''; Change = ''; Supplies = '' }
            $tile = New-NetMapTile $d '#C62828' 0xE968; $tile.Width = 260; $tile.Margin = '6,0,6,0'; [void]$wp.Children.Add($tile) }
        [void]$p.Children.Add($wp)
    }
    $cats = & (Get-Module DomainUpdate) { $script:DUNetCats }
    foreach ($s in @($t.Subnets)) {
        $sv = @(foreach ($c in $cats.Keys) { @($s.Groups[$c]) | Where-Object { & $match $_ } })
        if (($f -or $onlyNew) -and -not $sv) { continue }
        [void]$p.Children.Add((New-NetMapLine))
        $box = New-Object System.Windows.Controls.Border; $box.Background = '#FAFBFD'; $box.BorderBrush = '#B26A00'; $box.BorderThickness = 2; $box.CornerRadius = 8; $box.Padding = '12,8'; $box.Margin = '4,0,4,0'
        $outer = New-Object System.Windows.Controls.StackPanel
        $h = New-Object System.Windows.Controls.TextBlock; $h.Text = "Netz $($s.Network)"; $h.FontSize = 16; $h.FontWeight = 'SemiBold'; $h.Foreground = '#B26A00'; [void]$outer.Children.Add($h)
        $h2 = New-Object System.Windows.Controls.TextBlock; $h2.Text = "Gateway $(if ($s.Gateway) { $s.Gateway } else { '-' }) · $($s.Count) Geräte$(if (-not $s.Scanned) { ' · nicht gescannt' } elseif ($s.ScannedBy) { " · gescannt von $($s.ScannedBy)" })$(if ($s.Source) { " · bekannt aus: $($s.Source)" })$(if ($s.Note) { "`n$($s.Note)" })"; $h2.TextWrapping = 'Wrap'; $h2.Foreground = '#666'; $h2.Margin = '0,0,0,8'; [void]$outer.Children.Add($h2)
        $used = @(foreach ($c in $cats.Keys) { if (@(@($s.Groups[$c]) | Where-Object { & $match $_ }).Count) { $c } })
        $ug = New-Object System.Windows.Controls.Primitives.UniformGrid; $ug.Tag = [math]::Max(1, $used.Count); $ug.Columns = $ug.Tag; $m.Grids += $ug
        if (-not $used) { $nt = New-Object System.Windows.Controls.TextBlock; $nt.Text = 'keine Geräte gefunden'; $nt.Foreground = '#777'; [void]$ug.Children.Add($nt) }
        foreach ($c in $used) { $meta = $cats[$c]; $list = @(@($s.Groups[$c]) | Where-Object { & $match $_ })
            $col = New-Object System.Windows.Controls.StackPanel; $col.Margin = '0,0,10,0'
            $hh = New-Object System.Windows.Controls.StackPanel; $hh.Orientation = 'Horizontal'; $hh.Margin = '0,0,0,6'
            [void]$hh.Children.Add((New-MenuGlyph $meta.Glyph $meta.Color 15)); $ht = New-Object System.Windows.Controls.TextBlock; $ht.Text = "  $($meta.Label) ($($list.Count))"; $ht.FontWeight = 'SemiBold'; $ht.Foreground = $meta.Color; [void]$hh.Children.Add($ht)
            [void]$col.Children.Add($hh)
            foreach ($d in $list) { if ($d.Status -in 'Neu', 'Unbekannt') { [void]$col.Children.Add((New-NetMapTile $d '#E65100' 0xE7BA)) } else { [void]$col.Children.Add((New-NetMapTile $d $meta.Color $meta.Glyph)) } }
            [void]$ug.Children.Add($col) }
        [void]$outer.Children.Add($ug); $box.Child = $outer; [void]$p.Children.Add($box)
    }
    if ($m.Window.IsLoaded) { if ($m.AutoFit) { Set-NetMapLayout -Fit } else { Set-NetMapLayout } }
}
# =============================================================================
# Sicherheitsvorlagen per GPO (v4.3): Defender, Microsoft 365 Apps, Edge, Chrome
# =============================================================================
$script:gbLevel = 'Empfohlen'
function Get-GpoBaselineTargetGui([string]$Product) {
    try { & (Get-Module DomainUpdate) { param($p) Get-DUGpoBaselineTarget -Product $p -Values @(Get-DUGpoRegistryValue -KeyPrefix ($script:DUGpoProducts[$p].Prefix -split '\|')) } $Product }
    catch { "DomainUpdate - $Product" }
}
function Show-GpoBaselineProposal([object[]]$Rows, [string]$Title = 'Vorschlag: Sicherheitsvorlagen setzen', [switch]$Local) {
    # Vorschlagsliste: jede Einstellung erläutert, Auswahl alle/markierte/keine, Wert und Ziel-GPO je Zeile änderbar. Rückgabe $true, wenn etwas gesetzt wurde.
    # Ab v5.3.0: Werte sind die eigenen Werte (gespeichert in Config\Sicherheitswerte.json), auch bereits gesetzte Einstellungen lassen sich ändern
    # und erneut setzen. -Local: dieser Computer (Registrierung) statt GPO.
    $Rows = @($Rows | Where-Object { $_ })
    if (-not $Rows) { [System.Windows.MessageBox]::Show('Keine Einstellungen ausgewählt.', 'Sicherheitsvorlagen') | Out-Null; return $false }
    $x = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="Vorschlag" Height="760" Width="1280" WindowStartupLocation="CenterOwner" FontFamily="Segoe UI" FontSize="13">
  <DockPanel Margin="8">
    <TextBlock Name="PHint" DockPanel.Dock="Top" TextWrapping="Wrap" Foreground="#555" Margin="0,0,0,6"/>
    <WrapPanel DockPanel.Dock="Top" Margin="0,0,0,6">
      <Button Name="PAll" Content="Alle auswählen" Padding="10,3" Margin="0,0,6,0"/>
      <Button Name="PNone" Content="Keine" Padding="10,3" Margin="0,0,6,0"/>
      <Button Name="PMarked" Content="Nur markierte Zeilen" Padding="10,3" Margin="0,0,6,0"/>
      <Button Name="PReset" Content="Markierte: Wert auf Empfehlung zurück" Padding="10,3" Margin="0,0,6,0"/>
      <Button Name="PGpo" Content="Ziel-GPO für markierte ändern …" Padding="10,3" Margin="0,0,6,0"/>
    </WrapPanel>
    <DockPanel DockPanel.Dock="Bottom" Margin="0,6,0,0">
      <Button Name="POk" DockPanel.Dock="Right" Content="Ausgewählte setzen …" Padding="14,4" Margin="6,0,0,0" FontWeight="SemiBold"/>
      <Button Name="PSave" DockPanel.Dock="Right" Content="Nur Werte merken" Padding="14,4" Margin="6,0,0,0" ToolTip="Ausgewählte Werte als eigene Werte speichern, ohne jetzt etwas zu setzen (Maßstab für die Prüfung, Vorbelegung beim nächsten Setzen)"/>
      <Button Name="PCancel" DockPanel.Dock="Right" Content="Abbrechen" Padding="14,4"/>
      <TextBlock Name="PCount" VerticalAlignment="Center"/>
    </DockPanel>
    <Border DockPanel.Dock="Bottom" BorderBrush="#C8D3DF" BorderThickness="1" Background="#F7F9FC" Padding="8,6" Margin="0,6,0,0">
      <ScrollViewer MaxHeight="160" VerticalScrollBarVisibility="Auto"><TextBlock Name="PDetail" TextWrapping="Wrap"/></ScrollViewer>
    </Border>
    <DataGrid Name="PGrid" AutoGenerateColumns="False" CanUserAddRows="False" CanUserDeleteRows="False" SelectionMode="Extended" RowHeaderWidth="0" Background="White" AlternatingRowBackground="#F8FAFC">
      <DataGrid.Columns>
        <DataGridTemplateColumn Header="Setzen" SortMemberPath="Setzen">
          <DataGridTemplateColumn.CellTemplate><DataTemplate><CheckBox IsChecked="{Binding Setzen, Mode=TwoWay, UpdateSourceTrigger=PropertyChanged}" HorizontalAlignment="Center" VerticalAlignment="Center"/></DataTemplate></DataGridTemplateColumn.CellTemplate>
        </DataGridTemplateColumn>
        <DataGridTextColumn Header="Produkt" Binding="{Binding Produkt}" IsReadOnly="True"/>
        <DataGridTextColumn Header="Einstellung" Binding="{Binding Einstellung}" IsReadOnly="True" Width="260"/>
        <DataGridTextColumn Header="Erläuterung" Binding="{Binding Erlaeuterung}" IsReadOnly="True" Width="*"/>
        <DataGridTextColumn Header="Ist" Binding="{Binding Ist}" IsReadOnly="True"/>
        <DataGridTextColumn Header="Empfohlen" Binding="{Binding Empfohlen}" IsReadOnly="True"/>
        <DataGridTextColumn Header="Quelle" Binding="{Binding Quelle}" IsReadOnly="True"/>
        <DataGridTextColumn Header="Wert (änderbar)" Binding="{Binding Wert, Mode=TwoWay, UpdateSourceTrigger=LostFocus}"/>
        <DataGridTextColumn Header="Ziel-GPO (änderbar)" Binding="{Binding Gpo, Mode=TwoWay, UpdateSourceTrigger=LostFocus}"/>
      </DataGrid.Columns>
    </DataGrid>
  </DockPanel>
</Window>
'@
    $level = if ($Local) { $script:lblLevel } else { $script:gbLevel }
    $w = New-DUWindow $x; $w.Window.Title = "$Title - Ebene $level"; $w.Local = [bool]$Local; $w.Level = $level
    $w.PHint.Text = 'Jede Zeile ist eine Einstellung mit Erläuterung. Haken = wird gesetzt (auch bereits gesetzte Einstellungen lassen sich erneut setzen). Werte und Ziel-GPO können je Zeile geändert werden (Doppelklick bzw. F2 in die Zelle). Ein abweichender Wert wird als IHR Wert gespeichert und ist danach der Maßstab für die Prüfung und die Vorbelegung beim nächsten Setzen - er wird nie von der Empfehlung überschrieben. "Markierte: Wert auf Empfehlung zurück" macht das rückgängig. Zeile anklicken = Details und Herstellerlink unten. Vor dem Setzen wird die Ziel-GPO gesichert (Backup-GPO); neue GPOs werden angelegt und mit der Domäne verknüpft.'
    if ($Local) {
        $w.PHint.Text = 'Jede Zeile ist eine Einstellung mit Erläuterung. Haken = wird in die Registrierung dieses Computers geschrieben (auch bereits gesetzte Einstellungen lassen sich erneut setzen). Werte je Zeile änderbar (Doppelklick bzw. F2). Ein abweichender Wert wird als IHR Wert gespeichert und ist danach der Maßstab für Prüfung und erneutes Setzen. "Markierte: Wert auf Empfehlung zurück" macht das rückgängig. Vorher Sicherung der alten Werte (Cache\AdBackup).'
        $w.PGpo.Visibility = 'Collapsed'; $w.PGrid.Columns[$w.PGrid.Columns.Count - 1].Visibility = 'Collapsed'
    }
    $dt = New-Object System.Data.DataTable
    foreach ($cn in 'Product', 'Produkt', 'Id', 'Einstellung', 'Erlaeuterung', 'Ist', 'Empfohlen', 'Quelle', 'Wert', 'Typ', 'Gpo', 'IstGpo', 'Doku', 'Schluessel', 'Status', 'Ebene') { [void]$dt.Columns.Add($cn, [string]) }
    [void]$dt.Columns.Add('Setzen', [bool])
    $tgt = @{}
    foreach ($r in $Rows) {
        if (-not $Local -and -not $tgt.ContainsKey($r.Product)) { $tgt[$r.Product] = Get-GpoBaselineTargetGui $r.Product }
        $row = $dt.NewRow()
        $emp = if ($null -ne $r.Empfohlen -and [string]$r.Empfohlen -ne '') { [string]$r.Empfohlen } else { [string]$r.Soll }
        $row.Product = [string]$r.Product; $row.Produkt = [string]$r.Produkt; $row.Id = [string]$r.Id; $row.Einstellung = [string]$r.Einstellung; $row.Erlaeuterung = [string]$r.Begruendung
        $row.Ist = [string]$r.Ist; $row.Empfohlen = $emp; $row.Wert = [string]$r.Soll; $row.Quelle = $(if ([string]$r.Soll -ne $emp) { 'eigener Wert' } else { 'Empfehlung' }); $row.Typ = [string]$r.Typ
        $row.Gpo = $(if ($Local) { 'lokal' } else { [string]$tgt[$r.Product] }); $row.IstGpo = [string]$r.GPO
        $row.Doku = [string]$r.Doku; $row.Schluessel = [string]$r.Schluessel; $row.Status = [string]$r.Status; $row.Ebene = [string]$r.Ebene
        $row.Setzen = ([string]$r.Status -ne 'OK')
        $dt.Rows.Add($row)
    }
    $w.Table = $dt; $w.Result = $false
    $w.PGrid.ItemsSource = $dt.DefaultView
    $w.UpdCount = { param($w) $n = @($w.Table.Rows | Where-Object { $_.Setzen }).Count; $w.PCount.Text = "$n von $($w.Table.Rows.Count) ausgewählt" }
    & $w.UpdCount $w
    foreach ($b in 'PAll', 'PNone', 'PMarked', 'PReset', 'PGpo', 'POk', 'PSave', 'PCancel') { $w[$b].Tag = $w }
    $w.PGrid.Tag = $w
    $script:gbProp = $w
    $dt.Add_ColumnChanged({ param($s, $e) if ($e.Column.ColumnName -eq 'Setzen') { if ($script:gbProp) { & $script:gbProp.UpdCount $script:gbProp } } })
    $w.PAll.Add_Click({ $w = $this.Tag; foreach ($r in $w.Table.Rows) { $r.Setzen = $true }; & $w.UpdCount $w })
    $w.PNone.Add_Click({ $w = $this.Tag; foreach ($r in $w.Table.Rows) { $r.Setzen = $false }; & $w.UpdCount $w })
    $w.PMarked.Add_Click({ $w = $this.Tag; $sel = @($w.PGrid.SelectedItems | ForEach-Object { $_.Row })
        if (-not $sel) { [System.Windows.MessageBox]::Show('Bitte zuerst Zeilen markieren (Strg/Umschalt + Klick).', 'Sicherheitsvorlagen') | Out-Null; return }
        foreach ($r in $w.Table.Rows) { $r.Setzen = ($sel -contains $r) }; & $w.UpdCount $w })
    $w.PReset.Add_Click({ $w = $this.Tag; [void]$w.PGrid.CommitEdit('Row', $true); foreach ($v in @($w.PGrid.SelectedItems)) { $v.Row.Wert = $v.Row.Empfohlen; $v.Row.Setzen = $true }; & $w.UpdCount $w })
    $w.PSave.Add_Click({ try { $w = $this.Tag
        [void]$w.PGrid.CommitEdit('Row', $true)
        $sel = @($w.Table.Rows | Where-Object { $_.Setzen }); if (-not $sel) { [System.Windows.MessageBox]::Show('Keine Einstellung ausgewählt.', 'Sicherheitsvorlagen') | Out-Null; return }
        $vals = @{}; foreach ($r in $sel) { $vals[[string]$r.Id] = ([string]$r.Wert).Trim() }
        $n = Invoke-DUModuleCmd { param($a, $v, $c) Update-DUOwnBaselineValues -Area $a -Values $v -ConfigPath $c } @($(if ($w.Local) { 'Lokal' } else { 'Gpo' }), $vals, $ui.TxtConfig.Text)
        foreach ($r in $sel) { $r.Quelle = $(if (([string]$r.Wert).Trim() -ne [string]$r.Empfohlen) { 'eigener Wert' } else { 'Empfehlung' }) }
        Add-Log "Sicherheitsvorlagen: eigene Werte gemerkt ($n Änderung(en))."
        [System.Windows.MessageBox]::Show("Werte gemerkt ($n Änderung(en)). Sie sind jetzt der Maßstab für die Prüfung; gesetzt wird erst mit 'Ausgewählte setzen'.", 'Sicherheitsvorlagen', 'OK', 'Information') | Out-Null
        $w.Result = $true } catch { Add-Log "FEHLER: $(Get-ErrText $_)"; [System.Windows.MessageBox]::Show($_.Exception.Message, 'Sicherheitsvorlagen', 'OK', 'Error') | Out-Null } })
    $w.PGpo.Add_Click({ $w = $this.Tag; $sel = @($w.PGrid.SelectedItems | ForEach-Object { $_.Row }); if (-not $sel) { return }
        $g = Show-Input 'Ziel-GPO für die markierten Zeilen (vorhandene GPO oder neuer Name - wird dann angelegt und mit der Domäne verknüpft):' 'Ziel-GPO' ([string]$sel[0].Gpo)
        if ($g) { foreach ($r in $sel) { $r.Gpo = $g.Trim() } } })
    $w.PGrid.Add_SelectionChanged({ $w = $this.Tag; $v = $this.SelectedItem; if (-not $v) { return }; $r = $v.Row
        $hint = if ($r.Typ -eq 'DWord') { 'Zahl (meist 1 = an/aktiv, 0 = aus; bei Regeln 1 = blockieren, 2 = nur überwachen, 6 = warnen).' } else { 'Text.' }
        $t = "$($r.Einstellung)   [$($r.Produkt), Ebene $($r.Ebene), Status: $($r.Status)]`n`nWarum: $($r.Erlaeuterung)`n`nIst: $($r.Ist)$(if ($r.IstGpo) { " (in GPO: $($r.IstGpo))" })   Empfohlen: $($r.Empfohlen)   Ihr Wert: $($r.Wert) ($($r.Quelle))   Wert: $hint`nRegistrierung: $($r.Schluessel) ($($r.Typ))`nAnleitung beim Hersteller: $($r.Doku)"
        Set-DetailText $w.PDetail $t })
    $w.PCancel.Add_Click({ $this.Tag.Window.Close() })
    $w.POk.Add_Click({ try { $w = $this.Tag
        [void]$w.PGrid.CommitEdit('Row', $true)
        $sel = @($w.Table.Rows | Where-Object { $_.Setzen })
        if (-not $sel) { [System.Windows.MessageBox]::Show('Keine Einstellung ausgewählt.', 'Sicherheitsvorlagen') | Out-Null; return }
        $bad = @(foreach ($r in $sel) { $e = Invoke-DUModuleCmd { param($t, $v) Test-DUGpoValueInput -Type $t -Value $v } @([string]$r.Typ, [string]$r.Wert); if ($e) { "$($r.Einstellung): $e" } })
        if ($bad) { [System.Windows.MessageBox]::Show("Bitte Werte korrigieren:`n`n$($bad -join "`n")", 'Sicherheitsvorlagen', 'OK', 'Warning') | Out-Null; return }
        $noGpo = @($sel | Where-Object { -not ([string]$_.Gpo).Trim() }); if ($noGpo) { [System.Windows.MessageBox]::Show('Bei mindestens einer Zeile fehlt die Ziel-GPO.', 'Sicherheitsvorlagen', 'OK', 'Warning') | Out-Null; return }
        $groups = @($sel | Group-Object { "$($_.Product)|$(([string]$_.Gpo).Trim())" })
        $line = { param($r) $wv = ([string]$r.Wert).Trim(); "   $($r.Einstellung): $($r.Ist) -> $wv$(if ($wv -ne [string]$r.Empfohlen) { ' (eigener Wert)' })$(if ($wv -eq [string]$r.Ist) { ' (erneut)' })" }
        $txt = foreach ($g in $groups) { $p = $g.Group[0]
            if ($w.Local) { "Dieser Computer - $($p.Produkt): $($g.Count) Einstellung(en)" }
            else { $isNew = -not @(Get-DUGpo -Name ([string]$p.Gpo).Trim()); "GPO '$(([string]$p.Gpo).Trim())'$(if ($isNew) { ' (NEU, verknüpft mit der Domäne)' }) - $($p.Produkt): $($g.Count) Einstellung(en)" }
            foreach ($r in @($g.Group | Select-Object -First 12)) { & $line $r }
            if ($g.Count -gt 12) { "   … und $($g.Count - 12) weitere" } }
        if ($w.Local) { $hint = @(foreach ($p in @($sel | ForEach-Object Product | Sort-Object -Unique)) { Invoke-DUModuleCmd { param($x) Get-DULocalBaselineHint -Product $x } @($p) }); if ($hint) { $txt = @($txt) + @('', "Hinweis: $($hint -join "`n")") } }
        $txt = @($txt) + @('', 'Abweichende Werte werden als Ihre Werte gespeichert.')
        if (-not (Confirm-Change ($txt -join "`n") 'Sicherheitsvorlagen setzen')) { return }
        $done = 0
        foreach ($g in $groups) { $p = $g.Group[0]
            $vals = @{}; foreach ($r in $g.Group) { $vals[[string]$r.Id] = ([string]$r.Wert).Trim() }
            $ids = @($g.Group | ForEach-Object { [string]$_.Id })
            try {
                if ($w.Local) { $res = Set-DULocalBaseline -Product $p.Product -Level $w.Level -Id $ids -Values $vals -Force -ConfigPath $ui.TxtConfig.Text -Confirm:$false
                                if ($res) { $done += [int]$res.Count; Add-Log "Sicherheitsvorlage $($p.Produkt) lokal: $($res.Count) Einstellung(en) gesetzt$(if ($res.Backup) { ", Sicherung: $($res.Backup)" })." } }
                else { $res = Set-DUGpoBaseline -Product $p.Product -Level $w.Level -Id $ids -Values $vals -Force -GpoName ([string]$p.Gpo).Trim() -ConfigPath $ui.TxtConfig.Text -Confirm:$false
                       if ($res) { $done += [int]$res.Count; Add-Log "Sicherheitsvorlage $($p.Produkt): $($res.Count) Einstellung(en) in GPO '$($res.GpoName)' gesetzt." } } }
            catch { Add-Log "FEHLER $($p.Produkt): $(Get-ErrText $_)"; [System.Windows.MessageBox]::Show("$($p.Produkt): $($_.Exception.Message)", 'Sicherheitsvorlagen', 'OK', 'Error') | Out-Null } }
        [System.Windows.MessageBox]::Show("$done Einstellung(en) gesetzt. $(if ($w.Local) { 'Edge/Chrome/Office übernehmen die Werte nach einem Neustart des Programms.' } else { 'Gilt nach gpupdate bzw. Neustart/Anmeldung.' })`n`nIhre Werte sind gespeichert und bleiben bearbeitbar (Liste: 'Bearbeiten / erneut setzen').", 'Sicherheitsvorlagen', 'OK', 'Information') | Out-Null
        $w.Result = ($w.Result -or $done -gt 0); $w.Window.Close() } catch { Add-Log "FEHLER: $(Get-ErrText $_)"; [System.Windows.MessageBox]::Show($_.Exception.Message, 'Sicherheitsvorlagen', 'OK', 'Error') | Out-Null } })
    [void]$w.Window.ShowDialog()
    [bool]$w.Result
}
function Show-AdmxStore {
    Show-ActionGrid 'ADMX-Vorlagen im Zentralspeicher' { @(Test-DUAdmxStore) } @('@Ampel=Ampel', 'Vorlage', 'Datei', 'Hinweis', 'Download=Download / Anleitung') @(
        @{ Label = 'Download-Seite öffnen'; Icon = 0xE774; NeedSel = $true; Default = $true; Act = { param($s) if ($s[0].Download) { Start-Process $s[0].Download } } }
        @{ Label = 'ADMX aus Ordner in den Zentralspeicher kopieren …'; Icon = 0xE8B7; Danger = $true; Act = { param($s)
            Add-Type -AssemblyName System.Windows.Forms
            $dlg = New-Object System.Windows.Forms.FolderBrowserDialog; $dlg.Description = 'Ordner mit den entpackten ADMX-Vorlagen (enthält *.admx und Sprachordner wie de-DE)'
            if ($dlg.ShowDialog() -ne 'OK') { return }
            $prev = Install-DUAdmx -Folder $dlg.SelectedPath -WhatIf -ConfigPath $ui.TxtConfig.Text
            if (-not (Confirm-Change "$($prev.Files) Vorlagendatei(en) nach`n$($prev.Store)`nkopieren ($($prev.New) neu)?" 'ADMX installieren')) { return }
            Install-DUAdmx -Folder $dlg.SelectedPath -Confirm:$false -ConfigPath $ui.TxtConfig.Text | Out-Null; 'reload' } }
    ) 'Die Einstellungen wirken auch ohne ADMX-Vorlagen. Mit Vorlagen im Zentralspeicher zeigt der GPO-Editor sie verständlich an (sonst nur als "Zusätzliche Registrierungseinstellungen"). Vorhandene Dateien werden vor dem Ersetzen gesichert (Cache\AdmxBackup).'
}
function Show-GpoBaselineGrid {
    $hint = "Ebene $($script:gbLevel). Geprüft werden ALLE GPOs der Domäne (Bestand). Maßstab ist Ihr eigener Wert, sonst die Empfehlung (Spalte Quelle). Grün = gesetzt wie Soll, Gelb = abweichend oder widersprüchlich, i = noch nicht gesetzt. Zeile anklicken = Erläuterung und Herstellerlink unten. 'Bearbeiten / erneut setzen' öffnet die Einstellungen (auch bereits gesetzte) mit änderbaren Werten; Ihre Werte werden gespeichert (Config\Sicherheitswerte.json) und nie von der Empfehlung überschrieben. " + (@($script:gbHints) -join ' ')
    Show-ActionGrid "Sicherheitsvorlagen per GPO - Ebene $($script:gbLevel)" { @(Test-DUGpoBaseline -Level $script:gbLevel -ConfigPath $ui.TxtConfig.Text | Sort-Object Produkt, @{ e = { @{ abweichend = 0; 'widersprüchlich' = 1; fehlt = 2; OK = 3 }[$_.Status] } }, Id) } @('@Ampel=Ampel', 'Status', 'Produkt', 'Ebene', 'Einstellung', 'Ist', 'Soll', 'Quelle', 'Empfohlen', 'GPO=gesetzt in GPO') @(
        @{ Label = 'Vorschlag anzeigen und setzen …'; Icon = 0xE73E; Danger = $true; Default = $true; Act = { param($s, $c)
            # mehrere markierte Zeilen, eine markierte bereits gesetzte Zeile (bearbeiten), sonst alle noch nicht passenden Einstellungen der Liste (Filter wird berücksichtigt)
            $rows = @($s); if ($rows.Count -eq 1 -and $rows[0].Status -ne 'OK') { $rows = @() }
            if (-not $rows) { $rows = @($c.AGrid.ItemsSource | Where-Object { $_.Status -ne 'OK' }) }
            if (-not $rows) { $rows = @($c.AGrid.ItemsSource) }
            if (Show-GpoBaselineProposal $rows) { 'reload' } } }
        @{ Label = 'Markierte bearbeiten / erneut setzen …'; Icon = 0xE70F; NeedSel = $true; Danger = $true; Act = { param($s)
            if (Show-GpoBaselineProposal @($s) 'Bearbeiten / erneut setzen') { 'reload' } } }
        @{ Label = 'Alle bearbeiten / erneut setzen …'; Icon = 0xE70F; NoMenu = $true; Danger = $true; Act = { param($s, $c)
            if (Show-GpoBaselineProposal @($c.AGrid.ItemsSource) 'Bearbeiten / erneut setzen') { 'reload' } } }
        @{ Label = 'Markierte: eigenen Wert entfernen (wieder Empfehlung) …'; Icon = 0xE7A7; NeedSel = $true; When = { param($s) [bool]@($s | Where-Object { $_.Quelle -eq 'eigener Wert' }) }; Act = { param($s)
            $own = @($s | Where-Object { $_.Quelle -eq 'eigener Wert' }); if (-not $own) { return }
            if (-not (Confirm-Change "Eigene Werte entfernen, Maßstab ist dann wieder die Empfehlung:`n`n$((@($own | ForEach-Object { "$($_.Einstellung): $($_.Soll) -> Empfehlung $($_.Empfohlen)" })) -join "`n")`n`nIn der GPO ändert sich dadurch noch nichts - zum Übernehmen danach 'bearbeiten / erneut setzen'." 'Eigene Werte entfernen')) { return }
            $null = Set-DUSecurityValue -Id @($own | ForEach-Object { [string]$_.Id }) -Reset -ConfigPath $ui.TxtConfig.Text -Confirm:$false; 'reload' } }
        @{ Label = 'Eigene Werte anzeigen'; Icon = 0xE8FD; NoMenu = $true; Act = { param($s)
            Show-TableWindow 'Eigene Werte der Sicherheitsvorlagen (Config\Sicherheitswerte.json)' @(Get-DUSecurityValue -ConfigPath $ui.TxtConfig.Text) @('Produkt', 'Id', 'Einstellung', 'Wert', 'Empfohlen', 'Gpo', 'Am', 'Von') } }
        @{ Label = 'Vorschlag für ein Produkt …'; Icon = 0xE762; Danger = $true; NoMenu = $true; Act = { param($s, $c)
            $a = Show-Input "Welches Produkt (Ebene $($script:gbLevel))?`nD = Microsoft Defender`nO = Microsoft 365 Apps`nE = Microsoft Edge`nC = Google Chrome" 'Sicherheitsvorlage' 'E'; if (-not $a) { return }
            $p = @{ D = 'Defender'; O = 'Office'; E = 'Edge'; C = 'Chrome' }[$a.Trim().ToUpper()]; if (-not $p) { return }
            $rows = @($c.All | Where-Object { $_.Product -eq $p }); if (Show-GpoBaselineProposal $rows "Vorschlag: $p") { 'reload' } } }
        @{ Label = 'Anleitung öffnen'; Icon = 0xE774; NeedSel = $true; When = { param($s) $s -and $s[0].Doku }; Act = { param($s) Start-Process $s[0].Doku } }
        @{ Label = 'GPO im Editor öffnen'; Icon = 0xE7C3; NeedSel = $true; When = { param($s) $s -and $s[0].GPO }; Act = { param($s) Edit-DUGpo -Name (($s[0].GPO -split ';\s*')[0]) -ConfigPath $ui.TxtConfig.Text } }
        @{ Label = 'Ebene wechseln …'; Icon = 0xE9E9; NoMenu = $true; Act = { param($s, $c)
            $a = Show-Input "Ebene:`nB = Basis (unkritisch, fast überall sinnvoll)`nE = Empfohlen (Microsoft-/Hersteller-Baseline)`nS = Streng (kann Benutzer einschränken)" 'Sicherheitsvorlagen' $script:gbLevel.Substring(0, 1); if (-not $a) { return }
            $l = @{ B = 'Basis'; E = 'Empfohlen'; S = 'Streng' }[$a.Trim().ToUpper()]; if (-not $l) { return }
            $script:gbLevel = $l; $c.Window.Title = "Sicherheitsvorlagen per GPO - Ebene $l"; 'reload' } }
        @{ Label = 'Bestand: alle Werte in den GPOs'; Icon = 0xE8FD; NoMenu = $true; Act = { param($s)
            $pref = @(& (Get-Module DomainUpdate) { foreach ($p in $script:DUGpoProducts.Values) { $p.Prefix -split '\|' } })
            Show-TableWindow 'Bestand: Defender/Office/Edge/Chrome-Einstellungen in allen GPOs' @(Get-DUGpoRegistryValue -KeyPrefix $pref | Select-Object GpoName, Key, ValueName, Type, Data, Deleted, GpoStatus, LinkedTo) @('GpoName', 'Key', 'ValueName', 'Type', 'Data', 'Deleted', 'GpoStatus', 'LinkedTo') } }
        @{ Label = 'ADMX-Vorlagen …'; Icon = 0xE8B7; NoMenu = $true; Act = { param($s) Show-AdmxStore } }
    ) $hint { param($r) "$($r.Einstellung)   [$($r.Produkt), Ebene $($r.Ebene), Status: $($r.Status)]`nWarum: $($r.Begruendung)`nIst: $($r.Ist)$(if ($r.GPO) { " (in GPO: $($r.GPO))" })   Soll: $($r.Soll) ($($r.Quelle))   Empfohlen: $($r.Empfohlen)   Registrierung: $($r.Schluessel) ($($r.Typ))`nAnleitung beim Hersteller: $($r.Doku)" }
}
$ui.MnuGpoBaseline.Add_Click({ try {
    $script:gbHints = @(& (Get-Module DomainUpdate) { foreach ($p in $script:DUGpoProducts.Values) { "$($p.Label): $($p.Hint)" } })
    Show-GpoBaselineGrid
} catch { Add-Log "FEHLER: $($_.Exception.Message)" } })

$ui.MnuNetMap.Add_Click({ try { Show-NetworkMap } catch { Add-Log "FEHLER: $($_.Exception.Message)"; [System.Windows.MessageBox]::Show($_.Exception.Message, 'Netzwerkplan') | Out-Null } })
$ui.BtnDdMap.Add_Click({ try { Show-NetworkMap } catch { Add-Log "FEHLER: $($_.Exception.Message)"; [System.Windows.MessageBox]::Show($_.Exception.Message, 'Netzwerkplan') | Out-Null } })

# =============================================================================
# Menüzeile: größer + kleine Symbole (Segoe Fluent Icons / MDL2, in Windows 10/11 und Server enthalten)
# =============================================================================
$iconFont = New-Object System.Windows.Media.FontFamily 'Segoe Fluent Icons, Segoe MDL2 Assets'
function New-MenuGlyph([int]$Code, [string]$Color = '#444', [double]$Size = 14) {
    $t = New-Object System.Windows.Controls.TextBlock
    $t.Text = [string][char]$Code; $t.FontFamily = $iconFont; $t.FontSize = $Size
    $t.Foreground = (New-Object System.Windows.Media.BrushConverter).ConvertFromString($Color)
    $t.VerticalAlignment = 'Center'; $t.HorizontalAlignment = 'Center'
    $t
}
$topIcons = @{ 'Datei' = 0xE8B7; 'Computer' = 0xE7F4; 'Updates und Software' = 0xE895; 'Benutzer' = 0xE77B; 'Richtlinien' = 0xE7C3; 'Drucker' = 0xE749
               'Netzwerk' = 0xE968; 'Prüfen und Überwachen' = 0xE9D9; 'Sicherheit' = 0xE72E; 'Einrichtung' = 0xE90F; 'Hilfe' = 0xE897 }
$subIcons = @{
    GrpPower = 0xE7E8; GrpWol = 0xE945; GrpSys = 0xE946; GrpVuln = 0xE7BA; GrpAd = 0xE902; GrpDev = 0xE7F8; GrpSecLight = 0xE72E; GrpLog = 0xE9F9; GrpWorker = 0xE898; GrpWinRM = 0xE703; GrpCache = 0xEDA2; GrpRsat = 0xE896; MnuMenuMap = 0xE8FD
    BtnEditConfig = 0xE70F; MnuPickConfig = 0xE8E5; BtnReport = 0xE8A5; BtnFolder = 0xE838; MnuReports = 0xE838; MnuExit = 0xE8BB
    BtnLocal = 0xE7F4; BtnManual = 0xE710; BtnPing = 0xE839; BtnActivity = 0xE9D9; MnuWol = 0xE7E8; MnuMacTable = 0xE80A
    MnuSysInfo = 0xE946; MnuSysCollect = 0xE721; MnuSysReport = 0xE8A5; MnuSysExport = 0xEDE1; MnuDdScan = 0xE968; MnuDdOpen = 0xE8A5; MnuDdExport = 0xEDE1; MnuSecurity = 0xE72E; MnuSecRefresh = 0xE72C; MnuSecExport = 0xEDE1; MnuDocSchedule = 0xE787; MnuOui = 0xE896
    MnuRestartNow = 0xE777; MnuShutdownNow = 0xE7E8; BtnRbSet = 0xE787; BtnRbGet = 0xE823; BtnRbClear = 0xE711
    MnuSwInstall = 0xE896; MnuSwUninstall = 0xE74D; MnuSwInventory = 0xE8FD
    MnuHistory = 0xE81C; MnuResetCache = 0xE90F; MnuBlockKB = 0xE72E; MnuUninstallKB = 0xE74D
    BtnWDeploy = 0xE898; BtnWStatus = 0xE9D9; BtnWRemove = 0xE74D; BtnWPublish = 0xE8B7; BtnWImport = 0xE896
    BtnRGpo = 0xE8D7; BtnRRemote = 0xE703; BtnRLocal = 0xE7F4; MnuMgmtIP = 0xE774
    MnuCacheInit = 0xE710; MnuCacheStatus = 0xEDA2; MnuCacheOpen = 0xE838
    MnuKev = 0xE72C; MnuVulnInfo = 0xE946; MnuGmsa = 0xE77B; MnuSign = 0xE8D7; MnuHttps = 0xE72E
    MnuIntrusion = 0xE7BA; MnuDhcpDns = 0xE968; MnuAdBackup = 0xE74E; MnuAdRestore = 0xE7A7; MnuReadme = 0xE897; MnuAbout = 0xE946; MnuSelfUpdate = 0xE895; MnuSelfUpdateUndo = 0xE7A7; MnuRsatLocal = 0xE896; MnuRsatRemote = 0xE703; MnuForeign = 0xE8D7; MnuForeignList = 0xE77B; MnuSetupFolder = 0xE838; MnuGpo = 0xE7C3; MnuPwd = 0xE8D7; MnuDrives = 0xEDA2; MnuPolicyReport = 0xE8A5; MnuGpoBackups = 0xE777; MnuUsers = 0xE77B; MnuGroups = 0xE902; MnuHomeShare = 0xE8B7; MnuRedirect = 0xE8DE; MnuPrinters = 0xE749; MnuPrinterMaps = 0xE7C3; MnuPrinterReport = 0xE8A5; MnuPrnHealth = 0xE9D9; MnuPrnHealthLast = 0xE81C; MnuPrnHealthReport = 0xE8A5; MnuAdHealth = 0xE9D9; MnuAdHealthLast = 0xE81C; MnuAdHealthReport = 0xE8A5; MnuDevHealth = 0xE7F8; MnuDevHealthLast = 0xE81C; MnuDevHealthReport = 0xE8A5; MnuLaps = 0xE72E; MnuLapsStatus = 0xE8D7; MnuLocalAdmin = 0xE77B; MnuNetDev = 0xE968; MnuNetDevLast = 0xE81C; MnuNetDevReport = 0xE8A5; MnuDrivers = 0xE950; MnuVulnOverview = 0xE7BA; MnuApprovals = 0xE8FB; MnuCerts = 0xEB95; MnuBackup = 0xE777; MnuLogAnalysis = 0xE9D9; MnuLogLast = 0xE81C; MnuLogSearch = 0xE721; MnuLogReport = 0xE8A5; MnuMonReport = 0xE8A5; MnuInactive = 0xE77B; MnuShares = 0xE8B7; MnuSecMonthly = 0xE8A5; MnuSecSchedule = 0xE787; MnuNetMap = 0xE968; MnuGpoBaseline = 0xE72E; MnuClientCheck = 0xE9D9; MnuClientCheckLast = 0xE81C; MnuWorkerGpo = 0xE7C3
}
try {
    foreach ($top in @($ui.MainMenu.Items)) {
        if ($top -isnot [System.Windows.Controls.MenuItem]) { continue }
        $text = [string]$top.Header
        $key = $text -replace '_', ''
        $sp = New-Object System.Windows.Controls.StackPanel; $sp.Orientation = 'Horizontal'
        if ($topIcons.ContainsKey($key)) { $g = New-MenuGlyph $topIcons[$key] '#2B579A' 15; $g.Margin = '0,0,6,0'; [void]$sp.Children.Add($g) }
        $at = New-Object System.Windows.Controls.AccessText; $at.Text = $text; $at.VerticalAlignment = 'Center'
        [void]$sp.Children.Add($at)
        $top.Header = $sp; $top.Padding = '10,5'
        $stack = New-Object System.Collections.Stack; foreach ($sub in @($top.Items)) { $stack.Push($sub) }
        while ($stack.Count) {
            $sub = $stack.Pop()
            if ($sub -isnot [System.Windows.Controls.MenuItem]) { continue }
            $sub.Padding = '6,5'
            $n = $sub.Name
            if ($n -and $subIcons.ContainsKey($n) -and -not $sub.IsCheckable) { $sub.Icon = New-MenuGlyph $subIcons[$n] '#2B579A' 14 }
            if ($n -like 'Grp*') { $sub.FontWeight = 'SemiBold' }
            foreach ($c in @($sub.Items)) { $stack.Push($c) }
        }
    }
} catch { Add-Log "Hinweis: Menüsymbole nicht geladen ($($_.Exception.Message))" }

# =============================================================================
# Lokal-Update-Tool (Einzelplatz ohne Domäne, ab v5.2): lokale Fenster und Lokal-Modus
# =============================================================================
function Get-UiCfgPath { $ui.TxtConfig.Text }
function New-LocalUserGui {
    $n = Show-Input "Anmeldename des neuen lokalen Kontos (max. 20 Zeichen):" 'Neues lokales Konto' ''
    if (-not $n) { return }
    $fn = Show-Input "Vollständiger Name (optional):" 'Neues lokales Konto' ''
    $adm = [System.Windows.MessageBox]::Show("Soll '$($n.Trim())' Administrator werden?`n`nEmpfehlung: Nein. Für die tägliche Arbeit ein Standardkonto, Administratorrechte nur für ein eigenes Verwaltungskonto.", 'Neues lokales Konto', 'YesNo', 'Question', 'No') -eq 'Yes'
    $p = @{ Name = $n.Trim(); Admin = $adm; Confirm = $false }; if ($fn) { $p.FullName = $fn.Trim() }
    $r = New-DULocalAccount @p
    if ($r) { Show-SecretWindow 'Neues lokales Konto' "Konto:      $($r.Name)$(if ($r.Admin) { ' (Administrator)' })`nKennwort:   $($r.Password)" 'Das Startkennwort wird nur jetzt angezeigt und nirgends gespeichert. Bei der ersten Anmeldung muss es geändert werden.' }
}
function Show-LocalUsersGui {
    Show-ActionGrid 'Lokale Benutzer und Administratoren' { @(Get-DULocalAccount -ConfigPath (Get-UiCfgPath)) } @('@Ampel=Status', 'Name', 'Vollname', 'Art', 'Admin=Administrator', 'Aktiv', 'LetzteAnmeldung=Letzte Anmeldung', 'KennwortGesetzt=Kennwort gesetzt', 'Hinweis') @(
        @{ Label = 'Neues Konto …'; Icon = 0xE8FA; NoMenu = $true; Act = { param($s) New-LocalUserGui; 'reload' } }
        @{ Label = 'Deaktivieren'; Icon = 0xE8F8; NeedSel = $true; Danger = $true; When = { param($s) [bool]@($s | Where-Object { $_.Aktiv -and $_.Art -ne 'System' }).Count }; Act = { param($s)
            $n = @($s | Where-Object { $_.Aktiv -and $_.Art -ne 'System' } | ForEach-Object Name)
            if (-not (Confirm-Change "Lokale Konten deaktivieren:`n$($n -join "`n")`n`nDie Konten bleiben erhalten und können jederzeit wieder aktiviert werden." 'Konten deaktivieren')) { return }
            Set-DULocalAccountEnabled -Name $n -Enabled $false -ConfigPath (Get-UiCfgPath) -Confirm:$false | Out-Null; 'reload' } }
        @{ Label = 'Aktivieren'; Icon = 0xE8FB; NeedSel = $true; When = { param($s) [bool]@($s | Where-Object { -not $_.Aktiv -and $_.Art -ne 'System' }).Count }; Act = { param($s)
            $n = @($s | Where-Object { -not $_.Aktiv -and $_.Art -ne 'System' } | ForEach-Object Name)
            if (-not (Confirm-Change "Lokale Konten aktivieren:`n$($n -join "`n")" 'Konten aktivieren')) { return }
            Set-DULocalAccountEnabled -Name $n -Enabled $true -ConfigPath (Get-UiCfgPath) -Confirm:$false | Out-Null; 'reload' } }
        @{ Label = 'Zum Administrator machen'; Icon = 0xE7EF; NeedSel = $true; When = { param($s) -not @($s)[0].Admin -and @($s)[0].Art -ne 'System' }; Act = { param($s)
            $n = @($s)[0].Name; if (-not (Confirm-Change "'$n' in die lokale Gruppe Administratoren aufnehmen?`n(wirksam ab der nächsten Anmeldung)" 'Administrator')) { return }
            Set-DULocalAdminMembership -Name $n -Admin $true -Confirm:$false | Out-Null; 'reload' } }
        @{ Label = 'Adminrechte entfernen'; Icon = 0xE7EF; NeedSel = $true; Danger = $true; When = { param($s) [bool]@($s)[0].Admin }; Act = { param($s)
            $n = @($s)[0].Name; if (-not (Confirm-Change "'$n' aus der lokalen Gruppe Administratoren entfernen (wird Standardbenutzer)?`nDas letzte aktive Administrator-Konto wird nie entfernt." 'Adminrechte entfernen')) { return }
            Set-DULocalAdminMembership -Name $n -Admin $false -Confirm:$false | Out-Null; 'reload' } }
        @{ Label = 'Neues Kennwort …'; Icon = 0xE8D7; NeedSel = $true; When = { param($s) @($s)[0].Art -eq 'Lokal' }; Act = { param($s)
            $n = @($s)[0].Name; if ([System.Windows.MessageBox]::Show("Für '$n' ein neues, zufälliges Kennwort setzen?`nDas alte Kennwort gilt danach nicht mehr (mit EFS verschlüsselte Dateien des Kontos werden unlesbar).", 'Neues Kennwort', 'YesNo', 'Warning', 'No') -ne 'Yes') { return }
            $r = Reset-DULocalAccountPassword -Name $n -Confirm:$false
            if ($r) { Show-SecretWindow 'Neues Kennwort' "Konto:      $($r.Name)`nKennwort:   $($r.Password)" "Wird nur jetzt angezeigt und nirgends gespeichert.$(if ($r.MustChange) { ' Bei der nächsten Anmeldung muss es geändert werden.' })" } } }
        @{ Label = 'Löschen …'; Icon = 0xE74D; NeedSel = $true; Danger = $true; When = { param($s) @($s)[0].Art -ne 'System' -and -not @($s)[0].Systemkonto }; Act = { param($s)
            $n = @($s)[0].Name; if (-not (Confirm-Change "Lokales Konto '$n' LÖSCHEN?`nDer Profilordner C:\Users\$n bleibt erhalten. Besser: erst nur deaktivieren." 'Konto löschen')) { return }
            Remove-DULocalAccount -Name $n -ConfigPath (Get-UiCfgPath) -Confirm:$false | Out-Null; 'reload' } }
        @{ Label = 'Anleitung öffnen'; Icon = 0xE897; NeedSel = $true; Default = $true; Act = { param($s) Start-Process @($s)[0].Doku } }
    ) 'Inaktive Konten werden nur vorgeschlagen - das Tool deaktiviert nie selbstständig. Das letzte aktive Administrator-Konto und das angemeldete Konto werden nie deaktiviert oder gelöscht. Systemkonten von Windows bleiben unverändert.' {
        param($r) "$($r.Name) ($($r.Art)$(if ($r.Admin) { ', Administrator' }), $(if ($r.Aktiv) { 'aktiv' } else { 'deaktiviert' }))`nLetzte Anmeldung: $($r.LetzteAnmeldung), Kennwort gesetzt: $($r.KennwortGesetzt), läuft ab: $($r.KennwortLaeuftAb)$(if ($r.Beschreibung) { "`nBeschreibung: $($r.Beschreibung)" })`n$($r.Hinweis)`nLink: $($r.Doku)" }
}
function Invoke-LocalPasswordSet {
    $p = if ($script:lpwdProfile -eq 'Eigene') { @{ Values = $script:pwdCustom } } else { @{ Profile = $script:lpwdProfile } }
    $prev = Set-DULocalPasswordPolicy @p -WhatIf -ConfigPath (Get-UiCfgPath)
    if (-not $prev -or $prev.Preview -eq 'keine Änderung') { $null = Set-DULocalPasswordPolicy @p -Confirm:$false -ConfigPath (Get-UiCfgPath); [System.Windows.MessageBox]::Show('Die lokale Richtlinie entspricht bereits diesen Werten. Die Werte sind als Ihre Werte gespeichert.', 'Kennwortrichtlinie') | Out-Null; return $false }
    if (-not (Confirm-Change "Lokale Kennwortrichtlinie ändern ($($script:lpwdProfile)):`n`n$($prev.Preview -replace '; ', "`n")`n`nGilt für neue Kennwörter; vorhandene Kennwörter bleiben gültig." 'Kennwortrichtlinie ändern')) { return $false }
    $r = Set-DULocalPasswordPolicy @p -Confirm:$false -ConfigPath (Get-UiCfgPath)
    if ($r.Changed) { [System.Windows.MessageBox]::Show("Lokale Kennwortrichtlinie gesetzt.`nSicherung: $($r.Backup)", 'Kennwortrichtlinie') | Out-Null }
    [bool]$r.Changed
}
function Show-LocalPasswordGrid {
    if (-not $script:lpwdProfile) {
        # zuletzt gesetztes Profil bzw. Ihre gespeicherten Werte als Maßstab
        $sv = Get-PasswordSavedGui; $script:lpwdProfile = 'Microsoft'
        if ($sv) { if ($sv.Profil -eq 'Eigene' -and $sv.Werte.Count) { $script:pwdCustom = $sv.Werte; $script:lpwdProfile = 'Eigene' } elseif ($sv.Profil -in 'Microsoft', 'BSI') { $script:lpwdProfile = $sv.Profil } }
    }
    Show-ActionGrid "Kennwort- und Sperrrichtlinie dieses Computers ($($script:lpwdProfile))" { if ($script:lpwdProfile -eq 'Eigene') { @(Test-DULocalPasswordPolicy -Values $script:pwdCustom) } else { @(Test-DULocalPasswordPolicy -Profile $script:lpwdProfile) } } @('@Bewertung=Bewertung', 'Richtlinie', 'Einstellung', 'Ist', 'Empfehlung', 'Hinweis') @(
        @{ Label = 'Microsoft-Empfehlung setzen …'; Icon = 0xE73E; Danger = $true; NoMenu = $true; Act = { param($s) $script:lpwdProfile = 'Microsoft'; [void](Invoke-LocalPasswordSet); 'reload' } }
        @{ Label = 'BSI-Orientierung setzen …'; Icon = 0xE73E; Danger = $true; NoMenu = $true; Act = { param($s) $script:lpwdProfile = 'BSI'; [void](Invoke-LocalPasswordSet); 'reload' } }
        @{ Label = 'Eigene Werte bearbeiten / setzen …'; Icon = 0xE70F; NoMenu = $true; Act = { param($s)
            $v = Show-PasswordValueDialog $script:pwdCustom; if (-not $v) { return }
            $script:pwdCustom = $v; $script:lpwdProfile = 'Eigene'; if ($script:pwdDialogAction -eq 'Set') { [void](Invoke-LocalPasswordSet) }; 'reload' } }
        @{ Label = 'Sicherung wiederherstellen …'; Icon = 0xE777; NoMenu = $true; Act = { param($s)
            $dlg = New-Object Microsoft.Win32.OpenFileDialog; $dlg.Filter = 'Sicherung (Lokal_Kennwortrichtlinie.inf)|Lokal_Kennwortrichtlinie.inf|INF (*.inf)|*.inf'
            try { $dlg.InitialDirectory = Join-Path (Split-Path (Get-Config).Reporting.OutputPath) 'Cache\AdBackup' } catch { }
            if (-not $dlg.ShowDialog()) { return }
            if (-not (Confirm-Change "Lokale Kennwortrichtlinie auf den Stand der Sicherung zurücksetzen?`n$($dlg.FileName)" 'Wiederherstellen')) { return }
            Restore-DULocalPasswordPolicy -Path $dlg.FileName -Confirm:$false; 'reload' } }
    ) 'Prüft die lokale Sicherheitsrichtlinie (secedit) gegen die gewählte Empfehlung. "Setzen" zeigt vorher eine Vorschau, fragt nach und sichert die alte Richtlinie (Cache\AdBackup). Microsoft: 14 Zeichen, kein Ablaufzwang, Sperre nach 10 Fehlversuchen für 10 Minuten.' {
        param($r) "$($r.Einstellung): $($r.Ist) (Empfehlung $($r.Empfehlung)) - $($r.Bewertung)$(if ($r.Hinweis) { "`n$($r.Hinweis)" })`nLink: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/password-policy" }
}
function Show-LocalBaselineGui {
    if (-not $script:lblLevel) { $script:lblLevel = 'Empfohlen' }
    Show-ActionGrid "Sicherheitsvorlagen lokal (Ebene $($script:lblLevel))" { @(Test-DULocalBaseline -Level $script:lblLevel -ConfigPath (Get-UiCfgPath)) } @('@Ampel=Status', 'Produkt', 'Einstellung', 'Ebene', 'Status=Stand', 'Ist', 'Soll', 'Quelle', 'Empfohlen') @(
        @{ Label = 'Markierte bearbeiten / setzen …'; Icon = 0xE73E; NeedSel = $true; Danger = $true; Act = { param($s)
            if (Show-GpoBaselineProposal @($s) 'Sicherheitsvorlagen lokal: bearbeiten / setzen' -Local) { 'reload' } } }
        @{ Label = 'Alle bearbeiten / erneut setzen …'; Icon = 0xE70F; NoMenu = $true; Danger = $true; Act = { param($s, $c)
            if (Show-GpoBaselineProposal @($c.AGrid.ItemsSource) 'Sicherheitsvorlagen lokal: bearbeiten / erneut setzen' -Local) { 'reload' } } }
        @{ Label = 'Markierte: eigenen Wert entfernen (wieder Empfehlung) …'; Icon = 0xE7A7; NeedSel = $true; When = { param($s) [bool]@($s | Where-Object { $_.Quelle -eq 'eigener Wert' }) }; Act = { param($s)
            $own = @($s | Where-Object { $_.Quelle -eq 'eigener Wert' }); if (-not $own) { return }
            if (-not (Confirm-Change "Eigene Werte entfernen, Maßstab ist dann wieder die Empfehlung:`n`n$((@($own | ForEach-Object { "$($_.Einstellung): $($_.Soll) -> Empfehlung $($_.Empfohlen)" })) -join "`n")`n`nIn der Registrierung ändert sich dadurch noch nichts - zum Übernehmen danach 'bearbeiten / setzen'." 'Eigene Werte entfernen')) { return }
            $null = Set-DUSecurityValue -Area Lokal -Id @($own | ForEach-Object { [string]$_.Id }) -Reset -ConfigPath (Get-UiCfgPath) -Confirm:$false; 'reload' } }
        @{ Label = 'Eigene Werte anzeigen'; Icon = 0xE8FD; NoMenu = $true; Act = { param($s)
            Show-TableWindow 'Eigene Werte der Sicherheitsvorlagen (Config\Sicherheitswerte.json)' @(Get-DUSecurityValue -Area Lokal -ConfigPath (Get-UiCfgPath)) @('Produkt', 'Id', 'Einstellung', 'Wert', 'Empfohlen', 'Am', 'Von') } }
        @{ Label = 'Alle offenen eines Produkts setzen …'; Icon = 0xE73E; Danger = $true; NoMenu = $true; Act = { param($s, $c)
            $p = Show-Input "Produkt: Defender, Office, Edge oder Chrome" 'Sicherheitsvorlagen' 'Edge'; if (-not $p) { return }
            $p = @('Defender', 'Office', 'Edge', 'Chrome') | Where-Object { $_ -like "$($p.Trim())*" } | Select-Object -First 1; if (-not $p) { return }
            $prev = Set-DULocalBaseline -Product $p -Level $script:lblLevel -WhatIf -ConfigPath (Get-UiCfgPath)
            if (-not $prev.Count) { [System.Windows.MessageBox]::Show("$p : alle Einstellungen der Ebene $($script:lblLevel) sind gesetzt.", 'Sicherheitsvorlagen') | Out-Null; return }
            if (-not (Confirm-Change "$p ($($script:lblLevel)): $($prev.Count) Einstellung(en):`n`n$((@($prev.Preview) | Select-Object -First 25) -join "`n")$(if ($prev.Hint) { "`n`nHinweis: $(@($prev.Hint) -join "`n")" })" 'Sicherheitsvorlagen setzen')) { return }
            $r = Set-DULocalBaseline -Product $p -Level $script:lblLevel -ConfigPath (Get-UiCfgPath) -Confirm:$false; if ($r.Backup) { Add-Log "Sicherung: $($r.Backup)" }; 'reload' } }
        @{ Label = 'Ebene wählen …'; Icon = 0xE71C; NoMenu = $true; Act = { param($s, $c)
            $l = Show-Input "Ebene: B = Basis (unkritisch), E = Empfohlen (Microsoft-/Hersteller-Baseline), S = Streng (kann Benutzer einschränken)" 'Ebene' 'E'; if (-not $l) { return }
            $script:lblLevel = @{ B = 'Basis'; E = 'Empfohlen'; S = 'Streng' }[$l.Trim().Substring(0, 1).ToUpper()]; if (-not $script:lblLevel) { $script:lblLevel = 'Empfohlen' }
            $c.Window.Title = "Sicherheitsvorlagen lokal (Ebene $($script:lblLevel))"; 'reload' } }
        @{ Label = 'Sicherung wiederherstellen …'; Icon = 0xE777; NoMenu = $true; Act = { param($s)
            $dlg = New-Object Microsoft.Win32.OpenFileDialog; $dlg.Filter = 'Sicherung (Lokal_Vorlage_*.json, Lokal_WU_*.json)|Lokal_*.json'
            try { $dlg.InitialDirectory = Join-Path (Split-Path (Get-Config).Reporting.OutputPath) 'Cache\AdBackup' } catch { }
            if (-not $dlg.ShowDialog()) { return }
            if (-not (Confirm-Change "Registrierungswerte auf den Stand der Sicherung zurücksetzen?`n$($dlg.FileName)" 'Wiederherstellen')) { return }
            Restore-DULocalBaseline -Path $dlg.FileName -Confirm:$false | Out-Null; 'reload' } }
        @{ Label = 'Anleitung öffnen'; Icon = 0xE897; NeedSel = $true; Default = $true; Act = { param($s) Start-Process @($s)[0].Doku } }
    ) 'Ohne Domäne werden die empfohlenen Richtlinienwerte direkt in die Registrierung geschrieben (HKLM\SOFTWARE\Policies, Microsoft 365 Apps auch HKCU des angemeldeten Kontos). Vorher Vorschau, Rückfrage und Sicherung. Edge/Chrome zeigen die Werte unter edge://policy bzw. chrome://policy.' {
        param($r) "$($r.Produkt) - $($r.Einstellung) [$($r.Ebene)]`nIst: $($r.Ist)   Soll: $($r.Soll) ($($r.Quelle), Empfehlung $($r.Empfohlen))   ($($r.Status))`n$($r.Begruendung)`nSchlüssel: $($r.Schluessel) ($($r.Typ))`nLink: $($r.Doku)" }
}
function Show-LocalPrintersGui {
    Show-ActionGrid 'Drucker dieses Computers' { @(Get-DULocalPrinter -ConfigPath (Get-UiCfgPath)) } @('@Ampel=Status', 'Name', 'Art', 'Anschluss', 'Treiber', 'Treiberdatum', 'Status=Druckerstatus', 'Auftraege=Aufträge', 'Standard', 'Hinweis') @(
        @{ Label = 'Warteschlange leeren'; Icon = 0xE894; NeedSel = $true; When = { param($s) [int]@($s)[0].Auftraege -gt 0 }; Act = { param($s)
            $n = @($s)[0].Name; if ([System.Windows.MessageBox]::Show("Alle $(@($s)[0].Auftraege) Aufträge von '$n' löschen?", 'Warteschlange', 'YesNo', 'Question', 'No') -ne 'Yes') { return }
            Clear-DULocalPrintQueue -Name $n -Confirm:$false; 'reload' } }
        @{ Label = 'Drucker entfernen …'; Icon = 0xE74D; NeedSel = $true; Danger = $true; Act = { param($s)
            $n = @($s)[0].Name; if (-not (Confirm-Change "Drucker '$n' von diesem Computer entfernen?`nTreiber und Anschluss bleiben, die Einstellungen werden gesichert." 'Drucker entfernen')) { return }
            Remove-DULocalPrinter -Name $n -ConfigPath (Get-UiCfgPath) -Confirm:$false | Out-Null; 'reload' } }
        @{ Label = 'Unbenutzte Treiber entfernen …'; Icon = 0xE74D; Danger = $true; NoMenu = $true; Act = { param($s)
            $prev = @(Remove-DULocalUnusedPrinterDriver -WhatIf 3>$null 6>$null)
            if (-not (Confirm-Change "Druckertreiber entfernen, die kein Drucker mehr verwendet (Microsoft-Treiber bleiben)?" 'Treiber entfernen')) { return }
            $r = @(Remove-DULocalUnusedPrinterDriver -Confirm:$false); [System.Windows.MessageBox]::Show("$(@($r | Where-Object Removed).Count) Treiber entfernt$(if (@($r | Where-Object { -not $_.Removed }).Count) { ", $(@($r | Where-Object { -not $_.Removed }).Count) noch in Benutzung bzw. gesperrt" }).", 'Druckertreiber') | Out-Null; 'reload' } }
        @{ Label = 'Drucker hinzufügen (Windows-Einstellungen)'; Icon = 0xE710; NoMenu = $true; Act = { param($s) Start-Process 'ms-settings:printers' } }
        @{ Label = 'Anleitung öffnen'; Icon = 0xE897; NeedSel = $true; Default = $true; Act = { param($s) Start-Process @($s)[0].Doku } }
    ) 'WSD-Anschlüsse ("automatisch gefunden") sind die häufigste Ursache für Drucker, die zeitweise offline sind: im Drucker eine feste IP-Adresse vergeben und einen TCP/IP-Anschluss verwenden. Treiber am besten direkt beim Hersteller laden.' {
        param($r) "$($r.Name) - $($r.Art) ($($r.Anschluss))`nTreiber: $($r.Treiber) $($r.Treiberversion) $($r.Treiberdatum)`nStatus: $($r.Status), Aufträge: $($r.Auftraege)$(if ($r.Freigegeben) { ', freigegeben' })`n$($r.Hinweis)" }
}
function Start-WuRepair([string[]]$Steps, [switch]$Full) {
    $p = @{ ConfigPath = (Get-UiCfgPath); Confirm = $false }; if ($Steps) { $p.Step = $Steps }; if ($Full) { $p.Full = $true }
    $pv = Invoke-DUModuleCmd { param($p) $q = @{} + $p; $q.Remove('Confirm'); $q.WhatIf = $true; Repair-DUWindowsUpdate @q } @(, $p)
    $plan = @($pv.Plan)
    # genau die bestätigten Schritte ausführen (die Prüfung könnte sich bis zum Start ändern)
    if (-not $Full -and $pv.Steps) { $p.Step = @($pv.Steps) }
    if (-not (Confirm-Change "Windows Update reparieren:`n`n$(@($plan) -join "`n`n")`n`nDas Tool startet NICHT selbst neu. Danach neu starten und erneut scannen." 'Windows Update reparieren')) { return }
    Start-Detached -Command 'Repair-DUWindowsUpdate' -Params $p -Label "Reparatur Windows Update läuft ($(if ($Full) { 'komplett, DISM/SFC dauern bis zu 45 Minuten' } else { @($pv.Steps) -join ', ' })) …" -OnDone { param($out)
        $r = @($out | Where-Object { $_.PSObject.Properties['Done'] })[0]
        if ($r) { [System.Windows.MessageBox]::Show("Erledigt:`n$(@($r.Done) -join "`n")$(if (@($r.Errors).Count) { "`n`nFehler:`n$(@($r.Errors) -join "`n")" })`n`n$($r.Hint)", 'Windows Update reparieren', 'OK', $(if (@($r.Errors).Count) { 'Warning' } else { 'Information' })) | Out-Null } }
}
function Show-WuHealthGui {
    Show-ActionGrid 'Windows Update prüfen und reparieren' { @(Get-DUWindowsUpdateHealth) } @('@Ampel=Status', 'Pruefung=Prüfung', 'Wert=Ergebnis', 'Fix=Reparatur') @(
        @{ Label = 'Empfohlene Reparatur …'; Icon = 0xE90F; Danger = $true; NoMenu = $true; Act = { param($s) Start-WuRepair } }
        @{ Label = 'Komplett (Dienste, Cache, DISM, SFC, winget) …'; Icon = 0xE90F; Danger = $true; NoMenu = $true; Act = { param($s) Start-WuRepair -Full } }
        @{ Label = 'Nur diesen Schritt ausführen …'; Icon = 0xE768; NeedSel = $true; Danger = $true; When = { param($s) [bool]@($s)[0].Fix }; Act = { param($s) Start-WuRepair -Steps @($s | Where-Object Fix | ForEach-Object Fix | Sort-Object -Unique) } }
        @{ Label = 'Nur Update-Cache leeren …'; Icon = 0xE74D; Danger = $true; NoMenu = $true; Act = { param($s) Start-WuRepair -Steps ClearCache } }
        @{ Label = 'Anleitung öffnen'; Icon = 0xE897; NeedSel = $true; Default = $true; When = { param($s) [bool]@($s)[0].Doku }; Act = { param($s) Start-Process @($s)[0].Doku } }
    ) 'Zuerst ausstehenden Neustart erledigen. "Empfohlene Reparatur" macht Dienste + Update-Cache und die vorgeschlagenen Schritte; "Komplett" zusätzlich DISM und SFC (dauert lange, läuft im Hintergrund weiter). Alte WSUS-Sperren (Reste einer früheren Domäne) werden mit Sicherung entfernt.' {
        param($r) "$($r.Pruefung) ($($r.Ampel))`nErgebnis: $($r.Wert)`nEmpfehlung: $($r.Empfehlung)$(if ($r.Fix) { "`nReparaturschritt: $($r.Fix)" })$(if ($r.Doku) { "`nLink: $($r.Doku)" })" }
}
function Show-LocalScheduleGui {
    $x = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="Automatisches Update (Zeitplan)" Height="520" Width="720" MinWidth="560" WindowStartupLocation="CenterOwner" FontFamily="Segoe UI" FontSize="13" ResizeMode="CanResizeWithGrip">
  <DockPanel Margin="12">
    <WrapPanel DockPanel.Dock="Bottom" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,10,0,0">
      <Button Name="SSave" Content="Speichern" Padding="14,4" Margin="0,0,8,4" FontWeight="SemiBold" IsDefault="True"/>
      <Button Name="SRun" Content="Jetzt einmal ausführen" Padding="10,4" Margin="0,0,8,4"/>
      <Button Name="SRemove" Content="Zeitplan entfernen" Padding="10,4" Margin="0,0,8,4"/>
      <Button Name="SClose" Content="Schließen" Padding="12,4" IsCancel="True"/>
    </WrapPanel>
    <TextBlock Name="SState" DockPanel.Dock="Top" TextWrapping="Wrap" Foreground="#1E3F70" Margin="0,0,0,10"/>
    <StackPanel>
      <TextBlock Text="Tage" FontWeight="SemiBold"/>
      <WrapPanel Margin="0,4,0,10">
        <CheckBox Name="DDaily" Content="täglich" Margin="0,0,16,4"/>
        <CheckBox Name="DMonday" Content="Mo" Margin="0,0,10,4"/><CheckBox Name="DTuesday" Content="Di" Margin="0,0,10,4"/><CheckBox Name="DWednesday" Content="Mi" Margin="0,0,10,4"/>
        <CheckBox Name="DThursday" Content="Do" Margin="0,0,10,4"/><CheckBox Name="DFriday" Content="Fr" Margin="0,0,10,4"/><CheckBox Name="DSaturday" Content="Sa" Margin="0,0,10,4"/><CheckBox Name="DSunday" Content="So" Margin="0,0,10,4"/>
      </WrapPanel>
      <WrapPanel Margin="0,0,0,10">
        <TextBlock Text="Uhrzeit" VerticalAlignment="Center" Width="120"/><TextBox Name="STime" Width="60" Padding="3" Text="12:00"/>
        <TextBlock Text="Aktion" VerticalAlignment="Center" Margin="20,0,8,0"/>
        <ComboBox Name="SMode" Width="200" SelectedIndex="0"><ComboBoxItem Content="Updates installieren" Tag="Install"/><ComboBoxItem Content="Nur prüfen und berichten" Tag="Scan"/></ComboBox>
      </WrapPanel>
      <TextBlock Text="Umfang" FontWeight="SemiBold"/>
      <WrapPanel Margin="0,4,0,10">
        <CheckBox Name="SWinget" Content="Programme (winget)" IsChecked="True" Margin="0,0,16,4"/>
        <CheckBox Name="SDrivers" Content="Treiber aus Windows Update" Margin="0,0,16,4"/>
        <CheckBox Name="SWake" Content="PC aus dem Energiesparmodus wecken" Margin="0,0,16,4"/>
      </WrapPanel>
      <TextBlock Text="Neustart" FontWeight="SemiBold"/>
      <WrapPanel Margin="0,4,0,10">
        <ComboBox Name="SReboot" Width="260" SelectedIndex="0"><ComboBoxItem Content="Aus (nur melden)" Tag="None"/><ComboBoxItem Content="Nur wenn nötig" Tag="IfRequired"/><ComboBoxItem Content="Immer" Tag="Force"/></ComboBox>
        <TextBlock Text="zur Uhrzeit (leer = gleich danach)" VerticalAlignment="Center" Margin="12,0,8,0"/><TextBox Name="SRebootAt" Width="60" Padding="3"/>
      </WrapPanel>
      <TextBlock TextWrapping="Wrap" Foreground="#555" Text="Die Aufgabe läuft als SYSTEM, auch ohne Anmeldung. War der PC zum Termin aus, wird der Lauf nachgeholt, sobald er läuft. Neustart wartet immer, bis laufende Installationen fertig sind. Funktionsupdates (z. B. 26H2) und neue Hauptversionen von Programmen werden nur mit Freigabe installiert (Menü Updates und Software > Freigaben). Berichte: Datei > Alle Reports."/>
    </StackPanel>
  </DockPanel>
</Window>
'@
    $w = New-DUWindow $x; $w.Window.Tag = $w
    $w.Days = 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'
    $w.Show = { param($w)
        $st = Get-DULocalUpdateSchedule
        $w.SState.Text = if ($st.Eingerichtet) { "Eingerichtet: $($st.Beschreibung)`nLetzter Lauf: $($st.LetzterLauf) $(if ($st.Ergebnis) { "(Ergebnis $($st.Ergebnis))" }), nächster Lauf: $($st.NaechsterLauf)" } else { 'Noch kein automatisches Update eingerichtet. Vorschlag: mittwochs 12:00 (nach dem Microsoft-Patchday am 2. Dienstag), Neustart aus.' }
        $t = $null; try { $t = Get-ScheduledTask -TaskPath '\DomainUpdate\' -TaskName 'DomainUpdate-Automatik' -ErrorAction Stop } catch { }
        if ($t) {
            $a = [string]@($t.Actions)[0].Arguments; $tr = @($t.Triggers)[0]
            try { $w.STime.Text = ([datetime]$tr.StartBoundary).ToString('HH:mm') } catch { }
            if ($tr.DaysInterval) { $w.DDaily.IsChecked = $true } else { $dw = [int]$tr.DaysOfWeek; $i = 0; foreach ($d in 'Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday') { $w["D$d"].IsChecked = [bool](($dw -band [math]::Pow(2, $i))); $i++ } }
            $w.SMode.SelectedIndex = $(if ($a -match '-ScanOnly') { 1 } else { 0 }); $w.SDrivers.IsChecked = ($a -match '-IncludeDrivers'); $w.SWinget.IsChecked = ($a -notmatch '-SkipWinget')
            $w.SReboot.SelectedIndex = $(if ($a -match '-RebootMode IfRequired') { 1 } elseif ($a -match '-RebootMode Force') { 2 } else { 0 })
            if ($a -match '-RebootAt "([^"]+)"') { $w.SRebootAt.Text = $Matches[1] }
            try { $w.SWake.IsChecked = [bool]$t.Settings.WakeToRun } catch { }
        } elseif (-not @($w.Days | Where-Object { $w["D$_"].IsChecked }).Count) { $w.DWednesday.IsChecked = $true }
    }
    & $w.Show $w
    $w.SSave.Add_Click({ $w = [System.Windows.Window]::GetWindow($this).Tag
        try {
            $days = if ($w.DDaily.IsChecked) { @('Daily') } else { @($w.Days | Where-Object { $w["D$_"].IsChecked }) }
            if (-not $days) { [System.Windows.MessageBox]::Show('Bitte mindestens einen Tag wählen.', 'Automatisches Update') | Out-Null; return }
            $p = @{ Days = $days; Time = $w.STime.Text.Trim(); Mode = [string]$w.SMode.SelectedItem.Tag; RebootMode = [string]$w.SReboot.SelectedItem.Tag; Confirm = $false }
            if ($w.SDrivers.IsChecked) { $p.IncludeDrivers = $true }; if (-not $w.SWinget.IsChecked) { $p.SkipWinget = $true }; if ($w.SWake.IsChecked) { $p.WakeToRun = $true }
            if ($w.SRebootAt.Text.Trim()) { $p.RebootAt = $w.SRebootAt.Text.Trim() }
            Register-DULocalUpdateSchedule @p | Out-Null; & $w.Show $w
            Add-Log "Automatisches Update gespeichert: $($w.SState.Text -replace "`n", ' ')"
        } catch { Add-Log "FEHLER: $(Get-ErrText $_)"; [System.Windows.MessageBox]::Show($_.Exception.Message, 'Automatisches Update', 'OK', 'Error') | Out-Null } })
    $w.SRun.Add_Click({ $w = [System.Windows.Window]::GetWindow($this).Tag
        try { Start-DULocalUpdateSchedule; [System.Windows.MessageBox]::Show('Das automatische Update läuft jetzt im Hintergrund (als SYSTEM). Den Bericht finden Sie danach unter Datei > Alle Reports.', 'Automatisches Update') | Out-Null; & $w.Show $w }
        catch { [System.Windows.MessageBox]::Show("Noch kein Zeitplan gespeichert oder Start nicht möglich: $($_.Exception.Message)", 'Automatisches Update', 'OK', 'Warning') | Out-Null } })
    $w.SRemove.Add_Click({ $w = [System.Windows.Window]::GetWindow($this).Tag
        if ([System.Windows.MessageBox]::Show('Automatisches Update entfernen?', 'Automatisches Update', 'YesNo', 'Question', 'No') -ne 'Yes') { return }
        try { Unregister-DULocalUpdateSchedule -Confirm:$false; & $w.Show $w } catch { [System.Windows.MessageBox]::Show($_.Exception.Message, 'Automatisches Update', 'OK', 'Error') | Out-Null } })
    $w.SClose.Add_Click({ [System.Windows.Window]::GetWindow($this).Close() })
    [void]$w.Window.ShowDialog()
}
$ui.MnuLUsers.Add_Click({ try { Show-LocalUsersGui } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuLPwd.Add_Click({ try { Show-LocalPasswordGrid } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuLBaseline.Add_Click({ try { Show-LocalBaselineGui } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuLPrinters.Add_Click({ try { Show-LocalPrintersGui } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuWuHealth.Add_Click({ try { Show-WuHealthGui } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuLSchedule.Add_Click({ try { Show-LocalScheduleGui } catch { Add-Log "FEHLER: $(Get-ErrText $_)"; [System.Windows.MessageBox]::Show($_.Exception.Message, 'Automatisches Update', 'OK', 'Error') | Out-Null } })

function Set-LokalMode {
    # Einzelplatz: nur Menüs, die ohne Domäne sinnvoll sind; Domänen-Einträge ausblenden (Code bleibt gleich, Fehlerbehebungen gelten für beide)
    $hide = 'MnuDdScan', 'MnuDdOpen', 'MnuDdExport', 'MnuDocSchedule', 'MnuNetDev', 'MnuNetDevLast', 'MnuNetDevReport', 'MnuTopSec', 'MnuTopSetup', 'BtnLocal', 'BtnManual', 'BtnPing', 'ChkAutoPing', 'GrpWol',
            'MnuUsers', 'MnuGroups', 'MnuInactive', 'MnuHomeShare', 'MnuRedirect',
            'MnuGpo', 'MnuPwd', 'MnuDrives', 'MnuPrinterMaps', 'MnuGpoBaseline', 'MnuPolicyReport', 'MnuGpoBackups',
            'MnuPrinters', 'MnuPrinterReport', 'MnuPrnHealth', 'MnuPrnHealthLast', 'MnuPrnHealthReport',
            'GrpAd', 'MnuDhcpDns', 'MnuAdBackup', 'MnuAdRestore', 'MnuShares', 'MnuSecMonthly', 'MnuSecSchedule', 'MnuResetCache',
            'TabAuto', 'TabDomain', 'PnlOU', 'ChkWol', 'ChkCache', 'ChkRebootSrv'
    foreach ($n in $hide) { if ($ui[$n]) { $ui[$n].Visibility = 'Collapsed' } }
    foreach ($n in 'MnuLUsers', 'MnuLPwd', 'MnuLBaseline', 'MnuLPrinters', 'MnuWuHealth', 'MnuLSchedule', 'ChkDrivers') { if ($ui[$n]) { $ui[$n].Visibility = 'Visible' } }
    $ic = @{ MnuLUsers = 0xE77B; MnuLPwd = 0xE8D7; MnuLBaseline = 0xE72E; MnuLPrinters = 0xE749; MnuWuHealth = 0xE90F; MnuLSchedule = 0xE787 }
    foreach ($k in $ic.Keys) { try { $ui[$k].Icon = New-MenuGlyph $ic[$k] '#2B579A' 14; $ui[$k].Padding = '6,5' } catch { } }
    if ($ui.MnuDevHealth) { $ui.MnuDevHealth.Header = 'Diesen Computer prüfen (Sicherheit, Betrieb, Härtung) …' }
    if ($ui.MnuNetMap) { $ui.MnuNetMap.Header = 'Netzwerk scannen und grafisch anzeigen (Netzwerkplan) …' }
    if ($ui.GrpDev) { $ui.GrpDev.Header = 'Geräteprüfung' }
    if ($ui.MnuCerts) { $ui.MnuCerts.Header = 'Ablaufende Zertifikate (Computer und eigene) …' }
    if ($ui.MnuBackup) { $ui.MnuBackup.Header = 'Datensicherung (Dateiversionsverlauf, Windows-Sicherung, Veeam, Schattenkopien) …' }
    if ($ui.MnuLogAnalysis) { $ui.MnuLogAnalysis.Header = 'Diesen Computer analysieren …' }
    if ($ui.MnuVulnOverview) { $ui.MnuVulnOverview.Header = 'Offene Updates nach Dringlichkeit (KEV/EPSS) …' }
    if ($ui.MnuSwInstall) { $ui.MnuSwInstall.Header = 'Software installieren …' }
    if ($ui.MnuSwUninstall) { $ui.MnuSwUninstall.Header = 'Software deinstallieren …' }
    if ($ui.MnuDrivers) { $ui.MnuDrivers.Header = 'Treiber und BIOS (Dell: suchen/installieren) …' }
    if ($ui.TglAutoPing) { $ui.TglAutoPing.Visibility = 'Collapsed' }
    if ($ui.TxtPHint) { $ui.TxtPHint.Text = "Tipp: Mit 'Nur Sicherheit / Kritisch' oder Filter gezielt auswählen, dann 'Auswahl installieren'. Schlägt ein Update fehl: Updates und Software > Windows Update prüfen und reparieren." }
    if ($ui.RunSteps) { $ui.RunSteps.Text = '     ① Scannen   →   ② Auswahl installieren   →   ③ Status prüfen      (dieser Computer)' }
    $window.Title = "$((Get-DUEdition).Name) v$guiVersion – $env:COMPUTERNAME"
    # Trennlinien aufräumen: keine doppelten, keine am Anfang/Ende eines Menüs
    $stack = New-Object System.Collections.Stack; foreach ($t in @($ui.MainMenu.Items)) { $stack.Push($t) }
    while ($stack.Count) {
        $m = $stack.Pop(); if ($m -isnot [System.Windows.Controls.MenuItem]) { continue }
        $prevSep = $true; $lastSep = $null
        foreach ($it in @($m.Items)) {
            if ($it -is [System.Windows.Controls.Separator]) { if ($prevSep) { $it.Visibility = 'Collapsed' } else { $it.Visibility = 'Visible'; $lastSep = $it; $prevSep = $true } }
            elseif ($it.Visibility -eq 'Visible') { $prevSep = $false; $lastSep = $null; $stack.Push($it) }
        }
        if ($lastSep) { $lastSep.Visibility = 'Collapsed' }
    }
}
# Fenstersymbol (Taskleiste, Alt+Tab) passend zur Ausgabe
try { $icoFile = Join-Path $scriptDir $(if ($script:IsLokal) { 'Icons\Lokal-Update-Tool.ico' } else { 'Icons\WinDomain-Toolkit.ico' }); if (Test-Path -LiteralPath $icoFile) { $window.Icon = [System.Windows.Media.Imaging.BitmapFrame]::Create((New-Object System.Uri($icoFile))) } } catch { }
if ($script:IsLokal) { try { Set-LokalMode } catch { Add-Log "Hinweis: Lokal-Modus: $(Get-ErrText $_)" } }

# --- v5.6: Selbstaktualisierung aus GitHub (Abfrage beim Start, Anzeige, Installation erst nach Genehmigung)
function Restart-Gui {
    $a = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$(Join-Path $scriptDir 'Show-DomainUpdateGui.ps1')`" -ConfigPath `"$($ui.TxtConfig.Text)`"$(if ($Local) { ' -Local' })"
    Start-Process -FilePath 'powershell.exe' -ArgumentList $a
    $window.Close()
}
function Show-SelfUpdateOffer($Info) {
    $x = [xml]@"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Neue Version verfügbar" Width="720" Height="560" WindowStartupLocation="CenterOwner" FontFamily="Segoe UI" FontSize="13">
  <DockPanel Margin="14">
    <TextBlock Name="UHead" DockPanel.Dock="Top" FontSize="17" FontWeight="Bold" TextWrapping="Wrap"/>
    <TextBlock Name="UInfo" DockPanel.Dock="Top" TextWrapping="Wrap" Margin="0,6,0,8"/>
    <WrapPanel DockPanel.Dock="Bottom" HorizontalAlignment="Right" Margin="0,10,0,0">
      <Button Name="UPage" Content="Release-Seite öffnen" Padding="12,4" Margin="0,0,8,0"/>
      <Button Name="USkip" Content="Diese Version überspringen" Padding="12,4" Margin="0,0,8,0"/>
      <Button Name="ULater" Content="Später" Padding="12,4" Margin="0,0,8,0" IsCancel="True"/>
      <Button Name="UOk" Content="Genehmigen und installieren" Padding="12,4" FontWeight="Bold"/>
    </WrapPanel>
    <TextBlock DockPanel.Dock="Bottom" TextWrapping="Wrap" Foreground="#555" Margin="0,8,0,0" Text="Vor dem Tausch werden ZIP und Prüfsumme (SHA-512) geprüft und alle geänderten Programmdateien gesichert (Hilfe › Letzte Aktualisierung rückgängig machen). Konfiguration, Freigaben, Sperrliste, Zugangsdaten, Cache und Berichte bleiben unverändert. Danach startet die Oberfläche neu."/>
    <TextBox Name="UNotes" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto" FontFamily="Consolas" FontSize="12"/>
  </DockPanel>
</Window>
"@
    $w = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $x)); $w.Owner = $window
    $c = @{}; foreach ($n in 'UHead', 'UInfo', 'UNotes', 'UPage', 'USkip', 'ULater', 'UOk') { $c[$n] = $w.FindName($n) }
    $c.UHead.Text = "$($Info.Product) $($Info.Latest) ist verfügbar (installiert: $($Info.Installed))"
    $pub = ''; try { if ($Info.Published) { $pub = ' vom ' + ([datetime]$Info.Published).ToString('dd.MM.yyyy') } } catch { }
    $c.UInfo.Text = "Release $($Info.Latest)$pub aus github.com/$($Info.Repository), Datei $($Info.ZipName) ($($Info.ZipSizeKB) KB)$(if (@($Info.NewerVersions).Count -gt 1) { ". Enthält die Versionen $(@($Info.NewerVersions) -join ', ')." } else { '.' })$(if (-not $Info.HasChecksum) { "`nACHTUNG: Das Release hat keine Prüfsumme (.sha512) - Installation nicht möglich." })"
    $c.UNotes.Text = $(if ($Info.Notes) { $Info.Notes } else { '(keine Release-Notes)' })
    $c.UOk.IsEnabled = [bool]$Info.HasChecksum
    $w.Tag = 'Later'
    $c.UPage.Tag = [string]$Info.Url
    $c.UPage.Add_Click({ try { Start-Process $this.Tag } catch { } })
    $c.USkip.Add_Click({ $w = [System.Windows.Window]::GetWindow($this); $w.Tag = 'Skip'; $w.Close() })
    $c.UOk.Add_Click({ $w = [System.Windows.Window]::GetWindow($this); $w.Tag = 'Install'; $w.Close() })
    [void]$w.ShowDialog()
    switch ([string]$w.Tag) {
        'Install' { Start-SelfUpdateInstall }
        'Skip'    { try { Set-DUSelfUpdateSkip -Version $Info.Latest; Add-Log "Version $($Info.Latest) wird nicht mehr automatisch angeboten (Hilfe › Nach neuer Version suchen zeigt sie weiterhin)." } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } }
        default   { Add-Log "Neue Version $($Info.Latest) verfügbar - später installieren über Hilfe › Nach neuer Version suchen." }
    }
}
function Start-SelfUpdateCheck([switch]$Manual) {
    $script:selfUpdManual = [bool]$Manual
    Start-Detached -Command 'Get-DUSelfUpdate' -Params @{ ConfigPath = $ui.TxtConfig.Text } -Label 'Suche neue Version auf GitHub …' -OnDone { param($o)
        $manual = $script:selfUpdManual
        $info = @($o) | Where-Object { $_ -and $_.PSObject.Properties['UpdateAvailable'] } | Select-Object -Last 1
        if (-not $info) {
            $msg = "Versionsprüfung auf GitHub nicht möglich$(if ($script:lastDetachedError) { ": $($script:lastDetachedError)" }). Internet/Proxy prüfen (SelfUpdate.Proxy)."
            Add-Log $msg; if ($manual) { [System.Windows.MessageBox]::Show($msg, 'Nach neuer Version suchen', 'OK', 'Warning') | Out-Null }; return
        }
        if (-not $info.UpdateAvailable) {
            Add-Log "$($info.Product) ist aktuell ($($info.Installed); neueste auf GitHub: $(if ($info.Latest) { $info.Latest } else { '-' }))."
            if ($manual) { [System.Windows.MessageBox]::Show("$($info.Product) ist aktuell.`n`nInstalliert: $($info.Installed)`nNeueste auf GitHub: $(if ($info.Latest) { $info.Latest } else { '-' })", 'Nach neuer Version suchen', 'OK', 'Information') | Out-Null }
            return
        }
        $mode = 'Ask'; try { $m = [string](Get-Config).SelfUpdate.Mode; if ($m) { $mode = $m } } catch { }
        if (-not $manual -and ($info.Skipped -or $mode -eq 'Notify')) { Add-Log "Neue Version $($info.Latest) verfügbar$(if ($info.Skipped) { ' (übersprungen)' }) - Hilfe › Nach neuer Version suchen."; return }
        Show-SelfUpdateOffer $info
    }
}
function Start-SelfUpdateInstall {
    if ($state.PS) { [System.Windows.MessageBox]::Show('Es läuft gerade ein Update-Lauf. Bitte erst danach aktualisieren.', 'Tool aktualisieren', 'OK', 'Warning') | Out-Null; return }
    Start-Detached -Command 'Install-DUSelfUpdate' -Params @{ ConfigPath = $ui.TxtConfig.Text; Confirm = $false } -Label 'Lade und installiere neue Version des Tools …' -OnDone { param($o)
        $r = @($o) | Where-Object { $_ -and $_.PSObject.Properties['Installed'] } | Select-Object -Last 1
        if (-not $r) { [System.Windows.MessageBox]::Show("Aktualisierung nicht möglich:`n`n$($script:lastDetachedError)`n`nDie bisherige Version bleibt unverändert.", 'Tool aktualisieren', 'OK', 'Error') | Out-Null; return }
        if (-not $r.Installed) { [System.Windows.MessageBox]::Show($r.Message, 'Tool aktualisieren', 'OK', 'Information') | Out-Null; return }
        $q = "Aktualisiert: $($r.From) → $($r.To) ($($r.Files) Dateien).`nSicherung: $($r.Backup)$(if (@($r.Hints).Count) { "`n`n" + (@($r.Hints) -join "`n") })`n`nOberfläche jetzt neu starten?"
        if ([System.Windows.MessageBox]::Show($q, 'Tool aktualisieren', 'YesNo', 'Question', 'Yes') -eq 'Yes') { Restart-Gui }
        else { Add-Log 'Die neue Version gilt nach dem nächsten Start der Oberfläche.' }
    }
}
function Show-SelfUpdateNotice($n) {
    $t = if ($n.Restored) { "Das Tool wurde auf $($n.To) zurückgesetzt." } else { "Das Tool wurde von $($n.From) auf $($n.To) aktualisiert ($($n.Files) Dateien)." }
    Add-Log $t
    $hint = @($n.Hints) -join "`n"
    $pkg = ''; try { $pkg = [string](Get-Config).Deployment.PackageShare } catch { }
    if ($n.WorkerChanged -and -not $script:IsLokal -and $pkg) {
        if ([System.Windows.MessageBox]::Show("$t`n`nDer Worker für die Clients hat sich geändert. Client-Paket auf $pkg jetzt neu veröffentlichen? Die Clients holen sich die neue Version dann selbst (GPO).", 'Tool aktualisiert', 'YesNo', 'Question', 'Yes') -eq 'Yes') {
            Start-Detached -Command 'Publish-DUWorkerPackage' -Params @{ ConfigPath = $ui.TxtConfig.Text } -Label 'Veröffentliche Client-Paket …'
        }
        return
    }
    [System.Windows.MessageBox]::Show("$t$(if ($hint) { "`n`n$hint" })`n`nSicherung der vorherigen Version: $($n.Backup)", 'Tool aktualisiert', 'OK', 'Information') | Out-Null
}
$ui.MnuSelfUpdate.Add_Click({ try { Start-SelfUpdateCheck -Manual } catch { Add-Log "FEHLER: $(Get-ErrText $_)" } })
$ui.MnuSelfUpdateUndo.Add_Click({ try {
    $b = @(Get-DUSelfUpdateBackup) | Select-Object -First 1
    if (-not $b) { [System.Windows.MessageBox]::Show('Es gibt keine Sicherung einer Aktualisierung.', 'Aktualisierung rückgängig machen', 'OK', 'Information') | Out-Null; return }
    if ([System.Windows.MessageBox]::Show("Zurück auf Version $($b.Von)?`n`nAktualisierung $($b.Von) → $($b.Auf) vom $(([datetime]$b.Datum).ToString('dd.MM.yyyy HH:mm')):`n$($b.Geaendert) Dateien werden zurückgesichert, $($b.Neu) neue Dateien entfernt. Konfiguration und Daten bleiben unverändert.`nVersion $($b.Auf) wird danach nicht mehr automatisch angeboten.", 'Aktualisierung rückgängig machen', 'YesNo', 'Warning', 'No') -ne 'Yes') { return }
    if ($state.PS) { [System.Windows.MessageBox]::Show('Es läuft gerade ein Update-Lauf. Bitte erst danach.', 'Aktualisierung rückgängig machen', 'OK', 'Warning') | Out-Null; return }
    $r = Restore-DUSelfUpdate -Backup $b.Backup -Confirm:$false
    $q = "$($r.Message)$(if (@($r.Errors).Count) { "`n`nFehler:`n$(@($r.Errors) -join "`n")" })`n`nOberfläche jetzt neu starten?"
    if ([System.Windows.MessageBox]::Show($q, 'Aktualisierung rückgängig machen', 'YesNo', 'Question', 'Yes') -eq 'Yes') { Restart-Gui }
} catch { Add-Log "FEHLER: $(Get-ErrText $_)"; [System.Windows.MessageBox]::Show($_.Exception.Message, 'Aktualisierung rückgängig machen', 'OK', 'Error') | Out-Null } })
$window.Add_ContentRendered({
    if ($script:selfUpdStarted) { return }; $script:selfUpdStarted = $true
    try { $n = Get-DUSelfUpdateNotice; if ($n) { Show-SelfUpdateNotice $n } } catch { Add-Log "Hinweis: Meldung zur Aktualisierung: $(Get-ErrText $_)" }
    try { if (Test-DUSelfUpdateDue -Config (Get-Config)) { Start-SelfUpdateCheck } } catch { Add-Log "Hinweis: automatische Versionsprüfung: $(Get-ErrText $_)" }
})

$window.Add_Closing({
    if ($state.PS) {
        $r = [System.Windows.MessageBox]::Show('Ein Lauf ist noch aktiv. Trotzdem schließen?', 'WinDomain Toolkit', 'YesNo', 'Warning')
        if ($r -ne 'Yes') { $_.Cancel = $true } else { Stop-RunProcess $state.PS; Remove-RunDir $state.PS }
    }
})

Update-Counters
$timer.Start()
foreach ($o in @($ui.Values)) { if ($o -is [System.Windows.Controls.DataGrid]) { Enable-GridWrap $o } }
[void]$window.ShowDialog()
$timer.Stop()
$dtimer.Stop()
