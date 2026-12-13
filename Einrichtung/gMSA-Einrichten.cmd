@echo off
rem DomainUpdate - Dienstkonto (gMSA) fuer die automatischen Laeufe einrichten. Auf dem Update-Server als Domaenen-Admin.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "OU="
set /p OU=OU der Clients fuer die Admin-GPO (Enter = keine GPO): 
if "%OU%"=="" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; New-DUServiceAccount -Confirm:$false"
) else (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; New-DUServiceAccount -TargetOU '%OU%' -Confirm:$false"
)
pause
