@echo off
rem DomainUpdate - Gruppen anzeigen, anlegen, kopieren, Mitglieder hinzufuegen/entfernen, Gruppen eines Benutzers uebertragen.
rem Vor Aenderungen wird die Mitgliederliste gesichert (Cache\AdBackup). Braucht RSAT AD.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo A = Gruppen anzeigen
echo N = Gruppe anlegen
echo K = Gruppe kopieren
echo H = Mitglieder hinzufuegen
echo E = Mitglieder entfernen
echo U = Gruppen eines Benutzers auf einen anderen uebertragen
set "MODE=A"
set /p MODE=Auswahl [A]: 
set "CMD="
if /i "%MODE%"=="A" %PS% "%MOD% Get-DUGroup | Where-Object { -not $_.BuiltIn } | Format-Table Name, Scope, Type, Members, Description -AutoSize"
if /i "%MODE%"=="N" goto new
if /i "%MODE%"=="K" goto copy
if /i "%MODE%"=="H" goto add
if /i "%MODE%"=="E" goto remove
if /i "%MODE%"=="U" goto transfer
goto end
:new
set "G="
set /p G=Name der Gruppe (z.B. GG-Buchhaltung): 
set "OU="
set /p OU=OU (DN, Enter = Container Users): 
if "%G%"=="" goto end
set "CMD=New-DUGroup -Name '%G%'"
if not "%OU%"=="" set "CMD=%CMD% -Path '%OU%'"
goto run
:copy
set "SRC="
set /p SRC=Vorlage (Gruppenname): 
set "G="
set /p G=Name der neuen Gruppe: 
set "M=N"
set /p M=Mitglieder mit uebernehmen? J/N [N]: 
if "%G%"=="" goto end
set "CM=$false"
if /i "%M%"=="J" set "CM=$true"
set "CMD=New-DUGroup -Name '%G%' -CopyFrom '%SRC%' -CopyMembers %CM%"
goto run
:add
set "G="
set /p G=Gruppe: 
set "U="
set /p U=Hinzufuegen (Anmeldenamen mit Komma): 
if "%U%"=="" goto end
set "CMD=Set-DUGroupMember -Group '%G%' -Add ('%U%' -split '\s*,\s*')"
goto run
:remove
set "G="
set /p G=Gruppe: 
set "U="
set /p U=Entfernen (Anmeldenamen mit Komma): 
if "%U%"=="" goto end
set "CMD=Set-DUGroupMember -Group '%G%' -Remove ('%U%' -split '\s*,\s*')"
goto run
:transfer
set "F="
set /p F=Gruppen kopieren von (Anmeldename): 
set "T="
set /p T=nach (Anmeldename): 
if "%T%"=="" goto end
set "CMD=Copy-DUGroupMembership -From '%F%' -To '%T%'"
:run
%PS% "%MOD% %CMD% -WhatIf"
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% %CMD% -Confirm:$false"
:end
pause
