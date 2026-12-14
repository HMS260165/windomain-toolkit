@echo off
rem Lokal-Update-Tool - Updates auf diesem Computer installieren (Windows Update + winget, optional Treiber). Neustart standardmaessig AUS.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "DRV=N"
set /p DRV=Treiber aus Windows Update mit installieren? J/N [N]: 
set "WG=J"
set /p WG=Programme per winget aktualisieren? J/N [J]: 
set "RB=A"
set /p RB=Neustart nach dem Update? A = aus (nur melden), B = nur wenn noetig, I = immer [A]: 
set "MODE=None"
set "MTXT=AUS (nur melden)"
if /i "%RB%"=="B" set "MODE=IfRequired"
if /i "%RB%"=="B" set "MTXT=nur wenn noetig"
if /i "%RB%"=="I" set "MODE=Force"
if /i "%RB%"=="I" set "MTXT=IMMER (wartet, bis Installationen fertig sind)"
set "X="
set "DTXT=nein"
if /i "%DRV%"=="J" set "X=-IncludeDrivers"
if /i "%DRV%"=="J" set "DTXT=ja"
set "WTXT=ja"
if /i "%WG%"=="N" set "X=%X% -SkipWinget"
if /i "%WG%"=="N" set "WTXT=nein"
echo.
echo Einstellungen:
echo   Computer : %COMPUTERNAME% (dieser Computer)
echo   Windows  : Sicherheits- und Qualitaetsupdates (Funktionsupdates nur mit Freigabe)
echo   Treiber  : %DTXT%
echo   winget   : %WTXT%
echo   Neustart : %MTXT%
echo.
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
if /i not "%OK%"=="J" goto abbruch
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\Start-DomainUpdate.ps1" -Local -RebootMode %MODE% %X%
goto ende
:abbruch
echo Abgebrochen.
:ende
pause
