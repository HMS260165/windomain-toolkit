@echo off
rem DomainUpdate - Ueberwachung: offene Updates nach Dringlichkeit (KEV/EPSS), ablaufende Zertifikate, Datensicherung. Nur lesen, aendert nichts.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo U = offene Updates nach Dringlichkeit (P1 = aktiv ausgenutzt laut CISA KEV)
echo Z = ablaufende Zertifikate (Server, Weboberflaechen, Webadressen)
echo A = Monitoring.Urls (Adressen fuer die Zertifikatspruefung) anzeigen/aendern (z. B. mail.firma.de, portal.firma.de:8443)
echo D = Datensicherung der Server (Windows Server-Sicherung, Veeam, Schattenkopien)
echo H = Computer mit der Sicherungssoftware angeben (nur wenn virtuelle Server nicht auf ihrem Hyper-V-Host gesichert werden, z. B. VMware)
echo F = Bundesland fuer die Feiertage festlegen (Wochenenden und Feiertage zaehlen beim Alter der Sicherung nicht mit)
echo B = Bericht aller drei Pruefungen (HTML/CSV)
echo M = Bericht nur mit Auffaelligkeiten erstellen und per Mail/Teams senden
set "MODE=U"
set /p MODE=Auswahl [U]: 
if /i "%MODE%"=="U" %PS% "%MOD% Get-DUVulnOverview | Format-Table Prioritaet, Name, Anzahl, Computer, KEV, Frist, FristStatus, EPSS -AutoSize -Wrap"
if /i "%MODE%"=="Z" %PS% "%MOD% Get-DUCertificateHealth | Where-Object Ampel -notlike 'Gr*' | Format-Table Ampel, Quelle, Name, Ablauf, Tage, Empfehlung -AutoSize -Wrap"
if /i "%MODE%"=="D" %PS% "%MOD% Get-DUBackupHealth | Format-Table Ampel, Computer, Pruefung, Wert, Empfehlung -AutoSize -Wrap"
if /i "%MODE%"=="B" %PS% "%MOD% $d = Export-DUMonitorReport; Start-Process (Join-Path $d.FullName 'Ueberwachung.html'); $d.FullName"
if /i "%MODE%"=="M" %PS% "%MOD% (Export-DUMonitorReport -OnlyIssues -Send).FullName"
if /i "%MODE%"=="A" goto urls
if /i "%MODE%"=="H" goto bhost
if /i "%MODE%"=="F" goto region
goto end
:urls
%PS% "%MOD% 'Aktuell: ' + ((Get-DUMonitorUrl) -join ', ')"
set "U="
set /p U=Neue Liste mit Komma (leer = unveraendert, - = alle entfernen): 
if "%U%"=="" goto end
set "V=('%U%' -split '\s*,\s*')"
if "%U%"=="-" set "V=@()"
%PS% "%MOD% Set-DUMonitorUrl -Url %V% -WhatIf"
set "OK=N"
set /p OK=So in die Konfiguration schreiben? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% Set-DUMonitorUrl -Url %V% -Confirm:$false"
:end
pause
exit /b
:bhost
set "BH="
set /p BH=Computername (leer = unveraendert, - = Eintrag entfernen): 
if "%BH%"=="" goto end
if "%BH%"=="-" set "BH= "
set "DU_BH=%BH%"
%PS% "%MOD% $n = $env:DU_BH.Trim(); if ($n -and $n -notmatch '^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$') { 'Kein gueltiger Computername.' } else { Set-DUConfigValue -Section Monitoring -Key BackupHost -Value $n -Confirm:$false; Get-DUBackupHealth | Format-Table Ampel, Computer, Pruefung, Wert, Empfehlung -AutoSize -Wrap }"
goto end
:region
set "RG="
set /p RG=Bundesland BW BY BE BB HB HH HE MV NI NW RP SL SN ST SH TH, DE = nur bundesweite (leer = unveraendert): 
if "%RG%"=="" goto end
set "DU_RG=%RG%"
%PS% "%MOD% $n = $env:DU_RG.Trim().ToUpper(); if ($n -notmatch '^(DE|BW|BY|BE|BB|HB|HH|HE|MV|NI|NW|RP|SL|SN|ST|SH|TH)$') { 'Unbekanntes Kuerzel.' } else { Set-DUConfigValue -Section Monitoring -Key HolidayRegion -Value $n -Confirm:$false }"
goto end
