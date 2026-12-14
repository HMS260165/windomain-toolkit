@echo off
rem Lokal-Update-Tool - Windows Update pruefen und reparieren (Dienste, Update-Cache, DISM, SFC, winget, alte WSUS-Reste). Startet NIE selbst neu.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo Pruefe Windows Update ...
%PS% "%MOD% Get-DUWindowsUpdateHealth | Format-Table Ampel, Pruefung, Wert, Fix -AutoSize -Wrap"
echo.
echo Reparatur:
echo   E = empfohlene Schritte (Dienste + Update-Cache + was die Pruefung vorschlaegt)
echo   K = komplett (zusaetzlich DISM und SFC, dauert bis zu 45 Minuten)
echo   C = nur Update-Cache leeren
echo   nichts = beenden
set "MODE="
set /p MODE=Auswahl [nichts]: 
set "ARG="
if /i "%MODE%"=="E" set "ARG= "
if /i "%MODE%"=="K" set "ARG=-Full"
if /i "%MODE%"=="C" set "ARG=-Step ClearCache"
if not defined ARG goto ende
echo.
echo Vorschau:
%PS% "%MOD% (Repair-DUWindowsUpdate %ARG% -WhatIf).Plan"
echo.
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
if /i not "%OK%"=="J" goto abbruch
%PS% "%MOD% $r = Repair-DUWindowsUpdate %ARG% -Confirm:$false; 'Erledigt:'; $r.Done; if ($r.Errors) { ''; 'Fehler:'; $r.Errors }; ''; $r.Hint"
goto ende
:abbruch
echo Abgebrochen.
:ende
pause
