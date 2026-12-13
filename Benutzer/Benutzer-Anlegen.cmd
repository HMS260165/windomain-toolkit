@echo off
rem DomainUpdate - Benutzer anlegen, optional als Kopie einer Vorlage (OU, Gruppen, Abteilung, Anmeldeskript, Profil/Basisordner)
rem und mit persoenlichem Laufwerk. Startkennwort wird erzeugt und einmal angezeigt. Braucht RSAT AD.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
set "VN="
set /p VN=Vorname: 
set "NN="
set /p NN=Nachname: 
if "%VN%"=="" goto end
if "%NN%"=="" goto end
set "SAM="
set /p SAM=Anmeldename (Enter = automatisch vorname.nachname): 
set "TPL="
set /p TPL=Vorlage kopieren von (Anmeldename, Enter = keine): 
set "HR="
set /p HR=Stammpfad persoenliches Laufwerk (z.B. \\SERVER01\Home$, Enter = wie Vorlage/Konfiguration): 
set "CMD=New-DUUser -GivenName '%VN%' -Surname '%NN%'"
if not "%SAM%"=="" set "CMD=%CMD% -SamAccountName '%SAM%'"
if not "%TPL%"=="" set "CMD=%CMD% -Template '%TPL%'"
if not "%HR%"=="" set "CMD=%CMD% -HomeRoot '%HR%'"
%PS% "%MOD% %CMD% -WhatIf | Format-List Name, SamAccountName, UPN, Path, Department, HomeDrive, HomeDirectory, Groups"
set "OK=N"
set /p OK=So anlegen? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% %CMD% -Confirm:$false | Format-List"
:end
pause
