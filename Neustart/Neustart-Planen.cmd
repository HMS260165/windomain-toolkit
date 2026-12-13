@echo off
rem DomainUpdate - Neustart oder Herunterfahren planen - einmalig, taeglich oder woechentlich (Clients und Server). Als Administrator.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PCS="
set /p PCS=Computer (Enter = dieser Computer, mehrere mit Komma): 
if "%PCS%"=="" set "PCS=%COMPUTERNAME%"
set "WHEN="
set /p WHEN=Termin (z. B. 22:00 oder 13.12.2026 22:00): 
if "%WHEN%"=="" goto abbruch
set "REP=E"
set /p REP=E = einmalig, T = taeglich, W = woechentlich am Wochentag des Termins [E]: 
set "REPEAT=Once"
set "RTXT=einmalig"
if /i "%REP%"=="T" set "REPEAT=Daily"
if /i "%REP%"=="T" set "RTXT=taeglich"
if /i "%REP%"=="W" set "REPEAT=Weekly"
if /i "%REP%"=="W" set "RTXT=woechentlich"
set "ACT=N"
set /p ACT=N = Neustart, H = Herunterfahren [N]: 
set "ACTION=Restart"
set "ATXT=Neustart"
if /i "%ACT%"=="H" set "ACTION=Shutdown"
if /i "%ACT%"=="H" set "ATXT=HERUNTERFAHREN"
set "WARN=15"
set /p WARN=Vorwarnung in Minuten [15]: 
set "REQ=J"
set /p REQ=Nur wenn ein Neustart aussteht? J/N [J]: 
set "ONLY=$true"
set "OTXT=ja"
if /i "%REQ%"=="N" set "ONLY=$false"
if /i "%REQ%"=="N" set "OTXT=NEIN, in jedem Fall"
echo.
echo Einstellungen:
echo   Aktion          : %ATXT%
echo   Computer        : %PCS%
echo   Termin          : %WHEN%
echo   Wiederholung    : %RTXT%
echo   Vorwarnung      : %WARN% Minuten
echo   Nur wenn noetig : %OTXT%
echo.
set "OK=N"
set /p OK=So planen? J/N [N]: 
if /i not "%OK%"=="J" goto abbruch
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Set-DURebootSchedule -ComputerName ('%PCS%' -split '\s*,\s*') -At '%WHEN%' -WarnMinutes %WARN% -Repeat %REPEAT% -Action %ACTION% -OnlyIfRequired:%ONLY% -Confirm:$false | Format-Table ComputerName,Ok,Message -AutoSize -Wrap"
goto ende
:abbruch
echo Abgebrochen.
:ende
pause
