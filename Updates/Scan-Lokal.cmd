@echo off
rem DomainUpdate - nur pruefen, dieser Computer (ohne GUI). Fordert Adminrechte an.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\Start-DomainUpdate.ps1" -Local -ScanOnly
pause
