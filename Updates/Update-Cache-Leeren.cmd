@echo off
rem DomainUpdate - Reparatur: Windows-Update-Cache leeren (Enter = dieser Computer).
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PCS="
set /p PCS=Computer (Enter = dieser Computer): 
if "%PCS%"=="" set "PCS=%COMPUTERNAME%"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Reset-DUUpdateCache -ComputerName ('%PCS%' -split '\s*,\s*') -Confirm:$false | Format-Table -AutoSize -Wrap"
pause
