@echo off
rem Lokal-Update-Tool - Update-Verlauf dieses Computers anzeigen.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Get-DUUpdateHistory -ComputerName $env:COMPUTERNAME | Out-GridView -Title 'Update-Verlauf' -Wait"
