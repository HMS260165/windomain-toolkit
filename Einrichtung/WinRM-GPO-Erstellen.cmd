@echo off
rem DomainUpdate - GPO anlegen, die WinRM auf den Clients aktiviert (auf DC/Server mit GPMC als Domaenen-Admin ausfuehren)
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\Tools\Enable-DUWinRM-GPO.ps1"
pause
