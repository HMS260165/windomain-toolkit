@echo off
rem DomainUpdate - alle Skripte mit dem Codesignatur-Zertifikat signieren (Execution Policy AllSigned).
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Set-DUScriptSignature -Confirm:$false"
pause
