@echo off
rem DomainUpdate - Computer jetzt neu starten oder herunterfahren (ausserhalb von Updates). Als Administrator.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PCS="
set /p PCS=Computer (Enter = dieser Computer, mehrere mit Komma): 
if "%PCS%"=="" set "PCS=%COMPUTERNAME%"
set "ACT=N"
set /p ACT=N = neu starten, H = herunterfahren [N]: 
set "WARN=5"
set /p WARN=Vorwarnung in Minuten (0 = sofort) [5]: 
set "FRC=N"
set /p FRC=Auch Rechner mit laufender Installation? J/N [N]: 
set "CMDLET=Restart-DUComputer"
set "ATXT=NEU STARTEN"
if /i "%ACT%"=="H" set "CMDLET=Stop-DUComputer"
if /i "%ACT%"=="H" set "ATXT=HERUNTERFAHREN"
set "FORCE=$false"
set "FTXT=Rechner auslassen"
if /i "%FRC%"=="J" set "FORCE=$true"
if /i "%FRC%"=="J" set "FTXT=TROTZDEM ausfuehren"
echo.
echo Einstellungen:
echo   Aktion                : %ATXT%
echo   Computer              : %PCS%
echo   Vorwarnung (Minuten)  : %WARN%
echo   Laufende Installation : %FTXT%
echo.
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
if /i not "%OK%"=="J" goto abbruch
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; %CMDLET% -ComputerName ('%PCS%' -split '\s*,\s*') -WarnMinutes %WARN% -Force:%FORCE% -Confirm:$false | Format-Table ComputerName,Ok,Message -AutoSize -Wrap"
goto ende
:abbruch
echo Abgebrochen.
:ende
pause
