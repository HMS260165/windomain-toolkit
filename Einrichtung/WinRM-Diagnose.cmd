@echo off
rem DomainUpdate - WinRM auf DIESEM Client pruefen (Dienst, Listener, Netzwerkprofil, Firewall). Aendert nichts.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\Tools\WinRM-Client.ps1" -Diagnose
pause
