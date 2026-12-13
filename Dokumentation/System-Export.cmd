@echo off
rem DomainUpdate - Systemdetails exportieren (HTML, PDF + CSV fuer Excel): ein Rechner, mehrere oder alle. Als Administrator.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PCS="
set /p PCS=Computer (mehrere mit Komma, Enter = ALLE mit gespeicherten Daten): 
set "REF=N"
set /p REF=Vorher live neu abfragen? J/N [N]: 
set "R=$false"
if /i "%REF%"=="J" set "R=$true"
if "%PCS%"=="" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Export-DUSystemData -All -Refresh:%R% -Format Html,Csv,Pdf -Open | Select-Object FullName"
) else (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Export-DUSystemData -ComputerName ('%PCS%' -split '\s*,\s*') -Refresh:%R% -Format Html,Csv,Pdf -Open | Select-Object FullName"
)
pause
