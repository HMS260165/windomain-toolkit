@echo off
rem DomainUpdate - Windows LAPS: lokales Admin-Konto (Standard WS_Admin) mit eigenem, wechselndem Kennwort je Geraet. Vorschau, Rueckfrage, Sicherung.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
%PS% "%MOD% Test-DULapsSchema | Format-List WindowsLaps, LegacyLaps, Doku"
echo S = Stand aller Computer anzeigen
echo E = einrichten (Schema falls noetig, Rechte fuer OU, GPO 'DomainUpdate - LAPS')
echo K = Kennwort eines Computers anzeigen (wird nicht protokolliert)
echo N = Kennwort auf Geraeten sofort neu setzen
set "MODE=S"
set /p MODE=Auswahl [S]: 
if /i "%MODE%"=="S" %PS% "%MOD% Get-DULapsStatus | Format-Table -AutoSize"
if /i "%MODE%"=="K" goto pwd
if /i "%MODE%"=="N" goto reset
if /i not "%MODE%"=="E" goto end
set "OU="
set /p OU=OU(s) mit den Computern (DN, mehrere mit Semikolon): 
if "%OU%"=="" goto end
set "AN=WS_Admin"
set /p AN=Kontoname [WS_Admin]: 
set "SC=N"
set /p SC=AD-Schema erweitern, falls noch nicht geschehen (einmalig, nicht rueckgaengig, Schema-Admins)? J/N [N]: 
set "CMD=Initialize-DULaps -OrgUnit ('%OU%' -split '\s*;\s*') -AccountName '%AN%'"
if /i "%SC%"=="J" set "CMD=%CMD% -UpdateSchema"
%PS% "%MOD% (%CMD% -WhatIf).Plan"
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% (%CMD% -Confirm:$false).Steps"
goto end
:pwd
set "PC="
set /p PC=Computer: 
if not "%PC%"=="" %PS% "%MOD% Get-DULapsPassword -ComputerName '%PC%' | Format-List"
goto end
:reset
set "PC="
set /p PC=Computer (Namen mit Komma): 
if "%PC%"=="" goto end
set "OK=N"
set /p OK=Kennwort auf %PC% neu setzen? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% Reset-DULapsPassword -ComputerName ('%PC%' -split '\s*,\s*') -Confirm:$false | Format-Table -AutoSize"
:end
pause
