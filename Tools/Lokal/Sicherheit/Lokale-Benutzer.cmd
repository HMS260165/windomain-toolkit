@echo off
rem Lokal-Update-Tool - lokale Benutzer und Administratoren anzeigen, neues Konto anlegen, Konten deaktivieren/aktivieren.
rem Inaktive Konten werden nur vorgeschlagen. Das letzte aktive Administrator-Konto wird nie deaktiviert.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
%PS% "%MOD% Get-DULocalAccount | Format-Table Ampel, Name, Art, Admin, Aktiv, LetzteAnmeldung, Hinweis -AutoSize -Wrap"
echo.
echo   N = neues Konto (Standardbenutzer), A = neues Administrator-Konto
echo   D = Konto deaktivieren, E = Konto aktivieren, nichts = beenden
set "MODE="
set /p MODE=Auswahl [nichts]: 
if /i "%MODE%"=="N" goto neu
if /i "%MODE%"=="A" goto neu
if /i "%MODE%"=="D" goto aus
if /i "%MODE%"=="E" goto ein
goto ende
:neu
set "N="
set /p N=Anmeldename (max. 20 Zeichen): 
if "%N%"=="" goto abbruch
set "ADM=$false"
if /i "%MODE%"=="A" set "ADM=$true"
%PS% "%MOD% New-DULocalAccount -Name '%N%' -Admin:%ADM% -WhatIf"
set "OK=N"
set /p OK=So anlegen? J/N [N]: 
if /i not "%OK%"=="J" goto abbruch
%PS% "%MOD% $r = New-DULocalAccount -Name '%N%' -Admin:%ADM% -Confirm:$false; if ($r) { ''; 'Konto:    ' + $r.Name; 'Kennwort: ' + $r.Password; ''; 'Startkennwort wird nur jetzt angezeigt. Bei der ersten Anmeldung muss es geaendert werden.' }"
goto ende
:aus
set "N="
set /p N=Konto (Namen mit Komma): 
if "%N%"=="" goto abbruch
%PS% "%MOD% Set-DULocalAccountEnabled -Name ('%N%' -split '\s*,\s*') -Enabled $false -WhatIf"
set "OK=N"
set /p OK=So deaktivieren? J/N [N]: 
if /i not "%OK%"=="J" goto abbruch
%PS% "%MOD% Set-DULocalAccountEnabled -Name ('%N%' -split '\s*,\s*') -Enabled $false -Confirm:$false | Format-Table -AutoSize -Wrap"
goto ende
:ein
set "N="
set /p N=Konto (Namen mit Komma): 
if "%N%"=="" goto abbruch
set "OK=N"
set /p OK=%N% aktivieren? J/N [N]: 
if /i not "%OK%"=="J" goto abbruch
%PS% "%MOD% Set-DULocalAccountEnabled -Name ('%N%' -split '\s*,\s*') -Enabled $true -Confirm:$false | Format-Table -AutoSize -Wrap"
goto ende
:abbruch
echo Abgebrochen.
:ende
pause
