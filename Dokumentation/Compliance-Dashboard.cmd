@echo off
rem DomainUpdate - Compliance-Dashboard (Ampel je Computer, Verlauf je Woche) erzeugen und oeffnen.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; $f = Export-DUComplianceReport; Start-Process $f.FullName"
pause
