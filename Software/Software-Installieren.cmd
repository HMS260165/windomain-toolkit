@echo off
rem DomainUpdate - Software (winget) gezielt auf Computern installieren. Als Administrator.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PCS="
set /p PCS=Computer (Enter = dieser Computer, mehrere mit Komma): 
if "%PCS%"=="" set "PCS=%COMPUTERNAME%"
set "Q="
set /p Q=Suchbegriff im winget-Katalog (Enter = ueberspringen): 
if not "%Q%"=="" powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Find-DUSoftware -Query '%Q%' | Format-Table Name,Id,Version -AutoSize"
set "IDS="
set /p IDS=winget-Id(s), mehrere mit Komma (z. B. 7zip.7zip,Mozilla.Firefox): 
if "%IDS%"=="" exit /b
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Install-DUSoftware -ComputerName ('%PCS%' -split '\s*,\s*') -Id ('%IDS%' -split '\s*,\s*') -PassThru -Confirm:$false | Format-Table ComputerName,Status,Winget_Installed,Winget_Upgraded,Error -AutoSize -Wrap"
pause
