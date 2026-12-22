@echo off
rem Lokal-Update-Tool - Angriffspruefung: Anmeldungen und Fehlversuche aus dem Internet, neue Konten, Dienste und Aufgaben, offene Ports. Aendert nichts.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo Prueft, ob sich jemand aus dem Internet an diesem Computer angemeldet oder es versucht hat und was von aussen erreichbar ist.
echo Das dauert einige Minuten. Die Pruefung laeuft auch bei jeder Loganalyse mit.
echo.
set "DAYS=30"
set /p DAYS=Zeitraum in Tagen [30]: 
%PS% "%MOD% Get-DUIntrusionCheck -Days %DAYS% | Where-Object { $_.Ampel -ne 'Info' -or $_.Id -eq 'E00' } | Format-List Ampel, Bereich, Pruefung, Details, Empfehlung"
pause
