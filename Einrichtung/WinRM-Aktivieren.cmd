@echo off
rem DomainUpdate - WinRM sofort auf DIESEM Client aktivieren (ohne GPO). Als Administrator.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "SRVIP="
set /p SRVIP=IP des Update-Servers (z. B. 192.168.1.3, Enter = von ueberall erlauben): 
if "%SRVIP%"=="" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\Tools\WinRM-Client.ps1"
) else (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\Tools\WinRM-Client.ps1" -ServerIP %SRVIP%
)
pause
