@echo off
rem DomainUpdate - Update-Verlauf anzeigen (Enter = dieser Computer).
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PCS="
set /p PCS=Computer (Enter = dieser Computer): 
if "%PCS%"=="" set "PCS=%COMPUTERNAME%"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Get-DUUpdateHistory -ComputerName ('%PCS%' -split '\s*,\s*') | Out-GridView -Title 'Update-Verlauf' -Wait"
