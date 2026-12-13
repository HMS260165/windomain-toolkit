@echo off
rem DomainUpdate - RSAT-Verwaltungstools (DHCP, AD, Gruppenrichtlinien, DNS) installieren. Als Administrator.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
echo Server: Install-WindowsFeature, Windows 11: Add-WindowsCapability (Internet noetig, einige Minuten). Kein Neustart.
set "PCS="
set /p PCS=Computer (Enter = dieser Computer, mehrere mit Komma, z. B. Admin-Clients): 
if "%PCS%"=="" set "PCS=%COMPUTERNAME%"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Install-DURsatTools -ComputerName ('%PCS%' -split '\s*,\s*') -Confirm:$false | Format-Table ComputerName,Name,Result -AutoSize -Wrap"
pause
