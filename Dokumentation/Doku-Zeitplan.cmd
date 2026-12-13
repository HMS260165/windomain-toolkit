@echo off
rem DomainUpdate - Dokumentation zeitgesteuert: monatlich Netzwerk und Domaene, Systemdetails und Sicherheitsampel
rem erstellen und per Mail (PDF im Anhang) bzw. Teams senden. Mailserver: Reporting.SmtpServer in der Konfiguration.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
echo E = einrichten / aendern
echo J = jetzt einmal erstellen und senden (Test)
echo L = Zeitplan entfernen
set "MODE=E"
set /p MODE=Auswahl E/J/L [E]: 
set "MAIL="
if /i "%MODE%"=="L" goto remove
set /p MAIL=Empfaenger (mehrere mit Komma, Enter = Reporting.MailTo aus der Konfiguration): 
set "MAILARG="
if not "%MAIL%"=="" set "MAILARG=-MailTo ('%MAIL%' -split '\s*,\s*')"
if /i "%MODE%"=="J" goto now
set "DAY=1"
set /p DAY=Tag im Monat (1-28) [1]: 
set "UHR=06:00"
set /p UHR=Uhrzeit [06:00]: 
set "SCAN=J"
set /p SCAN=Mit Netzwerkscan? J/N [J]: 
set "NS=$false"
if /i "%SCAN%"=="N" set "NS=$true"
set "GMSA="
set /p GMSA=gMSA-Konto (z.B. CONTOSO\gmsa-update$), Enter = Benutzer und Kennwort abfragen: 
echo.
echo Zusammenfassung: monatlich am %DAY%. um %UHR%, Netzwerkscan: %SCAN%, Empfaenger: %MAIL%
set "OK=N"
set /p OK=So einrichten? J/N [N]: 
if /i not "%OK%"=="J" goto end
if "%GMSA%"=="" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Register-DUDocSchedule -DayOfMonth %DAY% -Time '%UHR%' -NoNetworkScan:%NS% %MAILARG% -Credential (Get-Credential -Message 'Konto mit Adminrechten auf den Rechnern')"
) else (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Register-DUDocSchedule -DayOfMonth %DAY% -Time '%UHR%' -NoNetworkScan:%NS% %MAILARG% -GmsaAccount '%GMSA%'"
)
goto end
:now
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Invoke-DUDocumentationRun %MAILARG% | Select-Object FullName"
goto end
:remove
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Unregister-DUDocSchedule"
:end
pause
