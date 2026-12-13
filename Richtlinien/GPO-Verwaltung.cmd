@echo off
rem DomainUpdate - Gruppenrichtlinien anzeigen, Bericht, bearbeiten, anlegen, verknuepfen, sichern, wiederherstellen.
rem Aenderungen nur nach Rueckfrage, vorher automatische Sicherung (Cache\GpoBackup). Bequemer: GUI, Menue Richtlinien.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo A = alle GPOs anzeigen
echo B = Bericht einer GPO (HTML)
echo E = GPO im Editor bearbeiten (vorher Sicherung)
echo N = neue GPO anlegen und verknuepfen
echo V = GPO mit OU/Domaene verknuepfen
echo S = alle GPOs sichern
echo W = GPO aus Sicherung wiederherstellen
set "MODE=A"
set /p MODE=Auswahl [A]: 
if /i "%MODE%"=="A" %PS% "%MOD% Get-DUGpo | Format-Table Name, Status, LinkedTo, UserSettings, ComputerSettings -AutoSize -Wrap"
if /i "%MODE%"=="S" %PS% "%MOD% Backup-DUGpo -All -Comment 'manuell' | Select-Object FullName"
if /i "%MODE%"=="W" goto restore
if /i "%MODE%"=="B" goto report
if /i "%MODE%"=="E" goto edit
if /i "%MODE%"=="N" goto new
if /i "%MODE%"=="V" goto link
goto end
:report
set "GPO="
set /p GPO=Name der GPO: 
if not "%GPO%"=="" %PS% "%MOD% Show-DUGpoReport -Name '%GPO%' | Out-Null"
goto end
:edit
set "GPO="
set /p GPO=Name der GPO: 
if not "%GPO%"=="" %PS% "%MOD% Edit-DUGpo -Name '%GPO%'"
goto end
:new
set "GPO="
set /p GPO=Name der neuen GPO: 
if "%GPO%"=="" goto end
set "OU="
set /p OU=Verknuepfen mit (z.B. OU=Benutzer,DC=contoso,DC=local, leer = nicht verknuepfen): 
set "CMD=New-DUGpo -Name '%GPO%'"
if not "%OU%"=="" set "CMD=New-DUGpo -Name '%GPO%' -LinkTo '%OU%'"
goto run
:link
set "GPO="
set /p GPO=Name der GPO: 
set "OU="
set /p OU=Verknuepfen mit (z.B. OU=Benutzer,DC=contoso,DC=local): 
if "%OU%"=="" goto end
set "CMD=Set-DUGpoLink -Name '%GPO%' -Target '%OU%' -Action Add"
goto run
:restore
%PS% "%MOD% Get-DUGpoBackup | Sort-Object Time | Format-Table Name, Time, Comment, Folder -AutoSize"
set "GPO="
set /p GPO=Name der GPO: 
set "DIR="
set /p DIR=Sicherungsordner (Spalte Folder): 
if "%DIR%"=="" goto end
set "CMD=Restore-DUGpo -Name '%GPO%' -Folder '%DIR%'"
:run
%PS% "%MOD% %CMD% -WhatIf | Out-Null"
call :ask
if /i "%OK%"=="J" %PS% "%MOD% %CMD% -Confirm:$false | Out-Null"
:end
pause
exit /b

:ask
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
exit /b
