@echo off
rem DomainUpdate - Updates installieren, dieser Computer (ohne GUI). Neustart standardmaessig AUS. Fordert Adminrechte an.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "RB=A"
set /p RB=Neustart nach dem Update? A = aus (nur melden), B = nur wenn noetig, I = immer [A]: 
set "MODE=None"
set "MTXT=AUS (nur melden)"
if /i "%RB%"=="B" set "MODE=IfRequired"
if /i "%RB%"=="B" set "MTXT=nur wenn noetig"
if /i "%RB%"=="I" set "MODE=Force"
if /i "%RB%"=="I" set "MTXT=IMMER"
echo.
echo Einstellungen:
echo   Computer : %COMPUTERNAME% (dieser Computer)
echo   Aktion   : Updates installieren (Windows Update + winget)
echo   Neustart : %MTXT%
echo.
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
if /i not "%OK%"=="J" goto abbruch
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\Start-DomainUpdate.ps1" -Local -RebootMode %MODE%
goto ende
:abbruch
echo Abgebrochen.
:ende
pause
