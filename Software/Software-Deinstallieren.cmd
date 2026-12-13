@echo off
rem DomainUpdate - Software remote deinstallieren (winget-Id, MSI-ProductCode oder Programmname). Als Administrator.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PCS="
set /p PCS=Computer (Enter = dieser Computer, mehrere mit Komma): 
if "%PCS%"=="" set "PCS=%COMPUTERNAME%"
set "Q="
set /p Q=Installierte Programme anzeigen, Filter (Enter = ueberspringen): 
if not "%Q%"=="" powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Get-DUSystemInfo -ComputerName ('%PCS%' -split '\s*,\s*') | ForEach-Object { $c = $_.ComputerName; $_.Software | Where-Object Name -like '*%Q%*' | Select-Object @{n='Computer';e={$c}},Name,Version,Key } | Format-Table -AutoSize"
set "NAMES="
set /p NAMES=Was deinstallieren? (winget-Id, {ProductCode} oder exakter Name, mehrere mit Komma): 
if "%NAMES%"=="" exit /b
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Uninstall-DUSoftware -ComputerName ('%PCS%' -split '\s*,\s*') -Name ('%NAMES%' -split '\s*,\s*') -Confirm:$false | Format-Table ComputerName,Item,Method,Result,RebootRequired -AutoSize -Wrap"
pause
