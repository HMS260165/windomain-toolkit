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
