@echo off
rem Lokal-Update-Tool - Sicherheitsvorlagen (Defender, Microsoft 365 Apps, Edge, Chrome) lokal pruefen und optional setzen. Vorher Sicherung.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
set "LV=E"
set /p LV=Ebene: B = Basis, E = Empfohlen, S = Streng [E]: 
set "LEVEL=Empfohlen"
if /i "%LV%"=="B" set "LEVEL=Basis"
if /i "%LV%"=="S" set "LEVEL=Streng"
%PS% "%MOD% Test-DULocalBaseline -Level %LEVEL% | Format-Table Produkt, Einstellung, Status, Ist, Soll -AutoSize -Wrap"
echo.
echo Setzen: D = Defender, O = Office (Microsoft 365 Apps), E = Edge, C = Chrome, nichts = beenden
set "P="
set /p P=Produkt [nichts]: 
set "PROD="
if /i "%P%"=="D" set "PROD=Defender"
if /i "%P%"=="O" set "PROD=Office"
if /i "%P%"=="E" set "PROD=Edge"
if /i "%P%"=="C" set "PROD=Chrome"
if not defined PROD goto ende
%PS% "%MOD% $r = Set-DULocalBaseline -Product %PROD% -Level %LEVEL% -WhatIf; $r.Preview; if ($r.Hint) { ''; 'Hinweis:'; $r.Hint }"
echo.
set "OK=N"
set /p OK=So setzen? J/N [N]: 
if /i not "%OK%"=="J" goto abbruch
%PS% "%MOD% $r = Set-DULocalBaseline -Product %PROD% -Level %LEVEL% -Confirm:$false; ''; 'Gesetzt: ' + $r.Count + ', Sicherung: ' + $r.Backup + '  (rueckgaengig: Restore-DULocalBaseline -Path <Sicherung>)'"
goto ende
:abbruch
echo Abgebrochen.
:ende
pause
