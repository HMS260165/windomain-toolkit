@echo off
rem Lokal-Update-Tool - Systemdetails dieses Computers (Hardware, Windows, Platten, USB, Software) als HTML-Bericht oeffnen.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Export-DUSystemReport -ComputerName $env:COMPUTERNAME -Refresh -Open | Out-Null"
pause
