@echo off
rem WinDomain Toolkit - Angriffspruefung: Anmeldungen und Fehlversuche aus dem Internet, neue Konten, Dienste und Aufgaben, offene Ports. Nur lesen, aendert nichts.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo Prueft, ob sich jemand aus dem Internet angemeldet oder es versucht hat und was von aussen erreichbar ist.
echo Die Pruefung laeuft auch bei jeder Loganalyse und beim Neuerfassen der Sicherheitsampel mit. Je Computer einige Minuten.
echo Eigene oeffentliche Adressen (Buero, VPN) stehen in der Konfiguration unter LogAnalysis.KnownAddresses.
echo.
set "PCS="
set /p PCS=Computer mit Komma (leer = alle Computer aus dem AD): 
set "DAYS=30"
set /p DAYS=Zeitraum in Tagen [30]: 
set "T="
if not "%PCS%"=="" set "T=-ComputerName ('%PCS%' -split '\s*,\s*')"
%PS% "%MOD% Get-DUIntrusionCheck %T% -Days %DAYS% | Where-Object { $_.Ampel -ne 'Info' -or $_.Id -eq 'E00' } | Format-List Computer, Ampel, Bereich, Pruefung, Details, Empfehlung"
pause
