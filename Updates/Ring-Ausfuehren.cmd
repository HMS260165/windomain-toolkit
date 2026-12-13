@echo off
rem DomainUpdate - einen Update-Ring aus der Konfiguration jetzt ausfuehren (Pilot, Breite, Server ...).
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "RING="
set /p RING=Ring (z. B. Pilot): 
if "%RING%"=="" exit /b
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\Start-DomainUpdate.ps1" -Ring "%RING%"
pause
