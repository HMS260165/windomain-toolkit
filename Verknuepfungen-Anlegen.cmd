@echo off
rem WinDomain Toolkit - Verknuepfungen mit Symbol im Startmenue (alle Startdateien, auch fuer die Windows-Suche) und auf dem Desktop anlegen. Fordert Adminrechte an.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
echo   A = anlegen / aktualisieren (Startmenue + Desktop)
echo   S = nur Startmenue (ohne Desktop)
echo   E = alle eigenen Verknuepfungen entfernen
set "MODE=A"
set /p MODE=Auswahl [A]: 
set "X="
if /i "%MODE%"=="S" set "X=-NoDesktop"
if /i "%MODE%"=="E" set "X=-Remove"
echo.
echo Vorschau:
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Tools\Verknuepfungen.ps1" %X% -WhatIf
echo.
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
if /i not "%OK%"=="J" goto abbruch
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Tools\Verknuepfungen.ps1" %X%
goto ende
:abbruch
echo Abgebrochen.
:ende
pause
