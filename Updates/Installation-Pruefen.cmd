@echo off
rem DomainUpdate - pruefen, ob gerade eine Installation laeuft. Enter = dieser Computer, sonst Namen kommagetrennt.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PCS="
set /p PCS=Computer (Enter = dieser Computer, z. B. DESKTOP10,SRV-DB01): 
if "%PCS%"=="" set "PCS=%COMPUTERNAME%"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Get-DUInstallActivity -ComputerName ('%PCS%' -split '\s*,\s*') | Format-List ComputerName,Busy,Reasons,RebootPending,LoggedOnUser"
pause
