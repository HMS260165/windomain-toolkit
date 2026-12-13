@echo off
rem DomainUpdate - Netzwerkgeraete und Fernwartungskarten pruefen (Switch, Router, Firewall, NAS, iDRAC/iLO). Ohne Anmeldung, aendert nichts.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo P = pruefen (Geraete aus der letzten Netzwerkdokumentation)
echo S = Netz neu scannen und pruefen
echo I = nur bestimmte IP-Adressen pruefen
echo L = letzte Pruefung anzeigen
echo R = Bericht (HTML/PDF/CSV)
echo F = Firmware einer Fernwartungskarte auslesen (Redfish, Konto der Karte noetig)
echo Standard-Zugangsdaten werden nur als Hinweis genannt und nie ausprobiert.
set "MODE=P"
set /p MODE=Auswahl [P]: 
set "FMT=Format-Table Ampel, Geraet, Typ, Pruefung, Wert -AutoSize -Wrap"
if /i "%MODE%"=="P" %PS% "%MOD% Get-DUNetDeviceHealth | %FMT%"
if /i "%MODE%"=="S" %PS% "%MOD% Get-DUNetDeviceHealth -Rescan | %FMT%"
if /i "%MODE%"=="L" %PS% "%MOD% Get-DUNetDeviceHealth -Cached | %FMT%"
if /i "%MODE%"=="R" %PS% "%MOD% Export-DUNetDeviceHealthReport -Cached -Format Html,Pdf,Csv -Open | Select-Object FullName"
if /i "%MODE%"=="I" goto ip
if /i "%MODE%"=="F" goto fw
goto end
:ip
set "IP="
set /p IP=IP-Adressen mit Komma: 
if "%IP%"=="" goto end
%PS% "%MOD% Get-DUNetDeviceHealth -IP ('%IP%' -split '\s*,\s*') | %FMT%"
goto end
:fw
set "IP="
set /p IP=IP-Adresse der Fernwartungskarte (iDRAC/iLO/XCC/BMC): 
if "%IP%"=="" goto end
%PS% "%MOD% Get-DUOobFirmware -IP '%IP%' -Credential (Get-Credential -Message 'Konto der Fernwartungskarte (Kennwort wird nicht gespeichert)') | Format-Table Komponente, Version, Datum, Aktualisierbar -AutoSize"
:end
pause
