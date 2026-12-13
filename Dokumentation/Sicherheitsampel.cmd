@echo off
rem DomainUpdate - Sicherheitsampel je Rechner (BitLocker, Virenschutz, Firewall, Secure Boot, lokale Admins, offene Updates),
rem Lizenzen/Garantie (Windows-Aktivierung, Office, Seriennummer) und Ereignisprotokoll (Fehler, Bluescreens, Fehlanmeldungen).
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
echo G = gespeicherte Systemdetails auswerten (schnell, ohne Zugriff auf die Rechner)
echo N = Rechner neu abfragen (WinRM)
set "MODE=G"
set /p MODE=Auswahl G/N [G]: 
set "PCS="
if /i "%MODE%"=="N" set /p PCS=Rechner (mehrere mit Komma, Enter = alle mit gespeicherten Systemdetails): 
set "REF=$false"
if /i "%MODE%"=="N" set "REF=$true"
set "FMT=Html,Pdf,Csv"
set /p FMT=Formate (Html,Pdf,Csv) [Html,Pdf,Csv]: 
if "%PCS%"=="" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Export-DUSecurityReport -All -Refresh:%REF% -Format ('%FMT%' -split '\s*,\s*') -Open | Select-Object FullName"
) else (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Export-DUSecurityReport -ComputerName ('%PCS%' -split '\s*,\s*') -Refresh:%REF% -Format ('%FMT%' -split '\s*,\s*') -Open | Select-Object FullName"
)
pause
