@echo off
rem Lokal-Update-Tool - Drucker dieses Computers anzeigen (WSD-Anschluss, alte Treiber, haengende Auftraege) und Warteschlange leeren.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
%PS% "%MOD% Get-DULocalPrinter | Format-Table Ampel, Name, Art, Anschluss, Treiber, Auftraege, Hinweis -AutoSize -Wrap"
echo.
set "N="
set /p N=Warteschlange leeren fuer Drucker (Name, leer = nichts): 
if "%N%"=="" goto ende
set "OK=N"
set /p OK=Alle Auftraege von '%N%' loeschen? J/N [N]: 
if /i not "%OK%"=="J" goto abbruch
%PS% "%MOD% Clear-DULocalPrintQueue -Name '%N%' -Confirm:$false"
goto ende
:abbruch
echo Abgebrochen.
:ende
pause
