@echo off
rem WinDomain Toolkit - regelmaessige Kopie des Active Directory auf einem Domaenencontroller, ohne Windows Server-Sicherung
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo Kopiert AD-Datenbank, SYSVOL, Gruppenrichtlinien und DNS-Zonen. Die Kopie enthaelt die Kennwort-Hashes der Domaene,
echo Zugriff haben nur Administratoren. Sie ersetzt keine Abbildsicherung der Domaenencontroller.
echo.
echo S = Stand anzeigen (alle Domaenencontroller, nur lesen)
echo E = einrichten oder aendern, erste Kopie sofort
echo J = jetzt eine Kopie anlegen
echo X = Aufgabe entfernen, vorhandene Kopien bleiben
echo W = etwas aus einer Kopie zurueckholen (Vergleich, Vorschau, Rueckfrage)
set "MODE=S"
set /p MODE=Auswahl [S]: 
if /i "%MODE%"=="S" %PS% "%MOD% Get-DUAdBackup | Format-List Computer, Ergebnis"
if /i "%MODE%"=="E" goto setup
if /i "%MODE%"=="J" goto now
if /i "%MODE%"=="X" goto remove
if /i "%MODE%"=="W" call "%~dp0AD-Wiederherstellung.cmd"
if /i "%MODE%"=="W" exit /b
goto end
:setup
set "DU_DC="
set /p DU_DC=Domaenencontroller (leer = automatisch, PDC-Emulator): 
echo Ziel: Ordner auf dem Domaenencontroller, z. B. D:\AD-Sicherung, oder Freigabe, z. B. \\SERVER01\AD-Sicherung
echo Bei einer Freigabe braucht das Computerkonto des Domaenencontrollers dort Vollzugriff (Freigabe und Ordner).
set "DU_PATH="
set /p DU_PATH=Ziel (leer = wie bisher, beim ersten Mal ein zweites Laufwerk, sonst C:): 
set "DU_DAYS="
set /p DU_DAYS=Alle wie viele Tage, 1 bis 14 (leer = wie bisher, beim ersten Mal 7): 
set "DU_KEEP="
set /p DU_KEEP=Wie viele Kopien behalten, 2 bis 60 (leer = wie bisher, beim ersten Mal 8): 
set "ARGS=-ComputerName ([string]$env:DU_DC).Trim() -Path ([string]$env:DU_PATH).Trim()"
if defined DU_DAYS set "ARGS=%ARGS% -Days $env:DU_DAYS"
if defined DU_KEEP set "ARGS=%ARGS% -Keep $env:DU_KEEP"
%PS% "%MOD% Set-DUAdBackup %ARGS% -WhatIf"
if errorlevel 1 goto end
set "OK=N"
set /p OK=So einrichten? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% (Set-DUAdBackup %ARGS% -Confirm:$false).Ergebnis"
goto end
:now
set "DU_DC="
set /p DU_DC=Domaenencontroller (leer = automatisch, PDC-Emulator): 
%PS% "%MOD% (Set-DUAdBackup -ComputerName ([string]$env:DU_DC).Trim() -Now -Confirm:$false).Ergebnis"
goto end
:remove
set "DU_DC="
set /p DU_DC=Domaenencontroller (leer = automatisch, PDC-Emulator): 
set "OK=N"
set /p OK=Aufgabe entfernen? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% (Set-DUAdBackup -ComputerName ([string]$env:DU_DC).Trim() -Remove -Confirm:$false).Ergebnis"
:end
pause
