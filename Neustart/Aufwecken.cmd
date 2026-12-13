@echo off
rem DomainUpdate - Computer per Wake-on-LAN wecken (MAC aus frueheren Laeufen oder DHCP).
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PCS="
set /p PCS=Computer (kommagetrennt): 
if "%PCS%"=="" exit /b
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Send-DUWakeOnLan -ComputerName ('%PCS%' -split '\s*,\s*')"
pause
