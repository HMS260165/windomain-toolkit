@echo off
rem Lokal-Update-Tool - lokale Kennwort- und Sperrrichtlinie pruefen (Microsoft-Empfehlung oder BSI-Orientierung) und optional setzen.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
set "PR=M"
set /p PR=Vergleich mit M = Microsoft, B = BSI [M]: 
set "PROF=Microsoft"
if /i "%PR%"=="B" set "PROF=BSI"
%PS% "%MOD% Test-DULocalPasswordPolicy -Profile %PROF% | Format-Table Bewertung, Einstellung, Ist, Empfehlung, Hinweis -AutoSize -Wrap"
echo.
%PS% "%MOD% (Set-DULocalPasswordPolicy -Profile %PROF% -WhatIf).Preview"
echo.
set "OK=N"
set /p OK=Lokale Richtlinie auf %PROF% setzen (alte wird gesichert)? J/N [N]: 
if /i not "%OK%"=="J" goto abbruch
%PS% "%MOD% $r = Set-DULocalPasswordPolicy -Profile %PROF% -Confirm:$false; 'Gesetzt: ' + $r.Changed + ', Sicherung: ' + $r.Backup"
goto ende
:abbruch
echo Abgebrochen.
:ende
pause
