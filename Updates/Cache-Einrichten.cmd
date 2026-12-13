@echo off
rem DomainUpdate - zentralen Download-Cache (Ordner + Freigabe) auf DIESEM Update-Server einrichten.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; $c = Import-DUConfig; Initialize-DUCache -Path $c.Cache.Path -ShareName (Split-Path $c.Cache.Share -Leaf) -Confirm:$false | Format-List; Get-DUCacheStatus | Format-List"
pause
