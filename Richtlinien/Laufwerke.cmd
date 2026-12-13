@echo off
rem DomainUpdate - Laufwerkszuordnungen (GPO-Einstellungen und Anmeldeskripte) anzeigen, anlegen, entfernen
rem und Vorschlaege aus den vorhandenen Freigaben der Server. Aenderungen mit Rueckfrage und vorheriger Sicherung.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo A = vorhandene Zuordnungen anzeigen (alle GPOs und Anmeldeskripte)
echo M = bestehende Zuordnung aendern (in derselben GPO)
echo V = Vorschlaege aus den Freigaben der Server
echo N = neue Zuordnung anlegen
echo E = Zuordnung entfernen
echo R = Bericht GPOs, Kennwoerter, Laufwerke, Vorschlaege (HTML/PDF/CSV)
set "MODE=A"
set /p MODE=Auswahl [A]: 
if /i "%MODE%"=="A" %PS% "%MOD% Get-DUDriveMap | Sort-Object Letter | Format-Table Letter, Path, Label, GroupText, SystemsText, Kind, Source -AutoSize -Wrap"
if /i "%MODE%"=="V" %PS% "%MOD% Get-DUDriveSuggestion | Format-Table Letter, Path, Category, Target, Systems, Reason -AutoSize -Wrap"
if /i "%MODE%"=="R" %PS% "%MOD% Export-DUPolicyReport -Format Html,Pdf,Csv -Open | Select-Object FullName"
if /i "%MODE%"=="N" goto new
if /i "%MODE%"=="E" goto remove
if /i "%MODE%"=="M" goto change
goto end
:new
set "LW="
set /p LW=Laufwerksbuchstabe (z.B. G): 
set "ZIEL="
set /p ZIEL=Ziel (z.B. \SERVER01\Daten, persoenlich: \SERVER01\Home$\%%USERNAME%%): 
set "LABEL="
set /p LABEL=Bezeichnung (optional): 
set "GRP="
set /p GRP=Nur fuer Gruppe(n), mehrere mit Komma (leer = alle Benutzer): 
set "SYS=A"
set /p SYS=Systeme: A = nur Arbeitsplaetze (empfohlen), S = nur Server, X = alle [A]: 
set "SYSV=Clients"
if /i "%SYS%"=="S" set "SYSV=Servers"
if /i "%SYS%"=="X" set "SYSV=All"
if "%LW%"=="" goto end
if "%ZIEL%"=="" goto end
set "CMD=$g = @('%GRP%' -split '\s*,\s*' | Where-Object { $_ }); $gp = Get-DUMapGpoSuggestion -Maps @(Get-DUDriveMap -NoScripts) -Default 'DomainUpdate - Laufwerke'; New-DUDriveMap -Letter '%LW%' -Path '%ZIEL%' -Label '%LABEL%' -Group $g -Systems %SYSV% -GpoName $gp"
echo Die Zuordnung kommt in die GPO, die bereits Laufwerkszuordnungen enthaelt (sonst 'DomainUpdate - Laufwerke').
goto run
:change
%PS% "%MOD% Get-DUDriveMap -NoScripts | Sort-Object Letter | Format-Table Letter, Path, Label, GroupText, SystemsText, GpoName, Uid -AutoSize"
set "GPO="
set /p GPO=GPO-Name: 
set "UID="
set /p UID=Uid der Zuordnung: 
if "%UID%"=="" goto end
set "ARGS="
set "LW="
set /p LW=Neuer Laufwerksbuchstabe (leer = unveraendert): 
if not "%LW%"=="" set "ARGS=%ARGS% -Letter '%LW%'"
set "ZIEL="
set /p ZIEL=Neues Ziel (leer = unveraendert): 
if not "%ZIEL%"=="" set "ARGS=%ARGS% -Path '%ZIEL%'"
set "LABEL="
set /p LABEL=Neue Bezeichnung (leer = unveraendert): 
if not "%LABEL%"=="" set "ARGS=%ARGS% -Label '%LABEL%'"
set "GRP="
set /p GRP=Gruppe(n) mit Komma (leer = unveraendert, - = alle Benutzer): 
if "%GRP%"=="-" set "ARGS=%ARGS% -Group @()"
if not "%GRP%"=="" if not "%GRP%"=="-" set "ARGS=%ARGS% -Group @('%GRP%' -split '\s*,\s*')"
set "SYS="
set /p SYS=Systeme: A = Arbeitsplaetze, S = Server, X = alle (leer = unveraendert): 
if /i "%SYS%"=="A" set "ARGS=%ARGS% -Systems Clients"
if /i "%SYS%"=="S" set "ARGS=%ARGS% -Systems Servers"
if /i "%SYS%"=="X" set "ARGS=%ARGS% -Systems All"
set "CMD=Set-DUDriveMap -GpoName '%GPO%' -Uid '%UID%' %ARGS%"
goto run
:remove
%PS% "%MOD% Get-DUDriveMap -NoScripts | Format-Table Letter, Path, Filters, GpoName, Uid -AutoSize"
set "GPO="
set /p GPO=GPO-Name: 
set "UID="
set /p UID=Uid der Zuordnung: 
if "%UID%"=="" goto end
set "CMD=Remove-DUDriveMap -GpoName '%GPO%' -Uid '%UID%'"
:run
%PS% "%MOD% %CMD% -WhatIf"
call :ask
if /i "%OK%"=="J" %PS% "%MOD% %CMD% -Confirm:$false"
:end
pause
exit /b

:ask
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
exit /b
