@echo off
rem Lokal-Update-Tool - Automatisches Update nach Zeitplan einrichten (geplante Aufgabe als SYSTEM, optional mit Treibern).
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo Aktuell:
%PS% "%MOD% $s = Get-DULocalUpdateSchedule; if ($s.Eingerichtet) { $s | Format-List Beschreibung, LetzterLauf, Ergebnis, NaechsterLauf } else { '  noch nicht eingerichtet' }"
echo.
echo   E = einrichten / aendern
echo   J = jetzt einmal ausfuehren
echo   L = entfernen
echo   nichts = beenden
set "MODE="
set /p MODE=Auswahl [nichts]: 
if /i "%MODE%"=="J" goto jetzt
if /i "%MODE%"=="L" goto loeschen
if /i not "%MODE%"=="E" goto ende
set "DAYS=Wednesday"
set /p DAYS=Tage (Daily oder Monday,Tuesday,Wednesday,Thursday,Friday,Saturday,Sunday) [Wednesday]: 
set "AT=12:00"
set /p AT=Uhrzeit [12:00]: 
set "AKT=I"
set /p AKT=I = installieren, S = nur pruefen [I]: 
set "DRV=N"
set /p DRV=Treiber aus Windows Update mit installieren? J/N [N]: 
set "WG=J"
set /p WG=Programme per winget aktualisieren? J/N [J]: 
set "RB=A"
set /p RB=Neustart: A = aus (nur melden), B = nur wenn noetig, I = immer [A]: 
set "RBAT="
if /i not "%RB%"=="A" set /p RBAT=Neustart zur Uhrzeit (leer = gleich nach dem Update): 
set "WAKE=N"
set /p WAKE=PC aus dem Energiesparmodus wecken? J/N [N]: 
set "X=-Days ('%DAYS%' -split '\s*,\s*') -Time '%AT%'"
if /i "%AKT%"=="S" set "X=%X% -Mode Scan"
if /i "%DRV%"=="J" set "X=%X% -IncludeDrivers"
if /i "%WG%"=="N" set "X=%X% -SkipWinget"
if /i "%RB%"=="B" set "X=%X% -RebootMode IfRequired"
if /i "%RB%"=="I" set "X=%X% -RebootMode Force"
if not "%RBAT%"=="" set "X=%X% -RebootAt '%RBAT%'"
if /i "%WAKE%"=="J" set "X=%X% -WakeToRun"
echo.
%PS% "%MOD% Register-DULocalUpdateSchedule %X% -WhatIf"
echo.
set "OK=N"
set /p OK=So einrichten? J/N [N]: 
if /i not "%OK%"=="J" goto abbruch
%PS% "%MOD% Register-DULocalUpdateSchedule %X% -Confirm:$false | Out-Null; Get-DULocalUpdateSchedule | Format-List Beschreibung, NaechsterLauf"
goto ende
:jetzt
%PS% "%MOD% Start-DULocalUpdateSchedule; 'Laeuft jetzt im Hintergrund (als SYSTEM). Bericht danach unter C:\DomainUpdate\Reports.'"
goto ende
:loeschen
set "OK=N"
set /p OK=Automatisches Update entfernen? J/N [N]: 
if /i not "%OK%"=="J" goto abbruch
%PS% "%MOD% Unregister-DULocalUpdateSchedule -Confirm:$false"
goto ende
:abbruch
echo Abgebrochen.
:ende
pause
