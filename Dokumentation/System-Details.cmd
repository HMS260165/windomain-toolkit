@echo off
rem DomainUpdate - Systemdetails (Hardware, OS, Platten, USB, Software) abfragen und als HTML-Bericht oeffnen. Als Administrator.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PCS="
set /p PCS=Computer (Enter = dieser Computer, mehrere mit Komma): 
if "%PCS%"=="" set "PCS=%COMPUTERNAME%"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Export-DUSystemReport -ComputerName ('%PCS%' -split '\s*,\s*') -Refresh -Open | Out-Null"
pause
