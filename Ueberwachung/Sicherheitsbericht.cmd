@echo off
rem DomainUpdate - Monatlicher Sicherheitsbericht (AD, inaktive Konten, Freigaben, Updates, Zertifikate, Datensicherung, Geraete). Erstellen, per Mail senden, Zeitplan.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo J = jetzt erstellen und anzeigen
echo M = jetzt erstellen und per Mail/Teams senden
echo E = monatlich automatisch einrichten (geplante Aufgabe)
echo X = automatische Aufgabe entfernen
set "MODE=J"
set /p MODE=Auswahl [J]: 
if /i "%MODE%"=="J" %PS% "%MOD% (Export-DUMonthlySecurityReport -Open).FullName"
if /i "%MODE%"=="M" %PS% "%MOD% (Export-DUMonthlySecurityReport -Send).FullName"
if /i "%MODE%"=="X" %PS% "%MOD% Unregister-DUSecurityReportSchedule -Confirm:$false"
if /i "%MODE%"=="E" goto sched
goto end
:sched
set "DAY=1"
set /p DAY=Tag im Monat (1-28) [1]: 
set "AT=07:00"
set /p AT=Uhrzeit [07:00]: 
set "MAIL="
set /p MAIL=Empfaenger mit Komma (leer = Reporting.MailTo): 
set "G="
set /p G=gMSA-Konto (z. B. CONTOSO\gmsa-update$), leer = Benutzer/Kennwort abfragen: 
set "ARGS=-DayOfMonth %DAY% -Time '%AT%'"
if not "%MAIL%"=="" set "ARGS=%ARGS% -MailTo ('%MAIL%' -split '\s*,\s*')"
if not "%G%"=="" set "ARGS=%ARGS% -GmsaAccount '%G%'"
if "%G%"=="" set "ARGS=%ARGS% -Credential (Get-Credential -Message 'Konto fuer den Sicherheitsbericht')"
set "PREV=-DayOfMonth %DAY% -Time '%AT%' -GmsaAccount '(Konto wird abgefragt)'"
if not "%G%"=="" set "PREV=-DayOfMonth %DAY% -Time '%AT%' -GmsaAccount '%G%'"
%PS% "%MOD% Register-DUSecurityReportSchedule %PREV% -WhatIf"
set "OK=N"
set /p OK=So einrichten? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% Register-DUSecurityReportSchedule %ARGS% -Confirm:$false"
:end
pause
