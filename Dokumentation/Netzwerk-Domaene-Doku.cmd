@echo off
rem DomainUpdate - Dokumentation Netzwerk und Domaene (AD, OUs, Rollen, Gruppen, Benutzer, GPOs, DHCP, DNS, Zertifikate, Netzwerkscan)
rem als HTML mit Grafiken, PDF und CSV. Auf einem Domaenenmitglied als Domaenen-Admin ausfuehren.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "SCAN=J"
set /p SCAN=Netzwerkscan durchfuehren (dauert einige Minuten)? J/N [J]: 
set "NS=$false"
if /i "%SCAN%"=="N" set "NS=$true"
set "NETZ="
set /p NETZ=Netze fuer den Scan (z.B. 192.168.1.0/24, mehrere mit Komma, Enter = automatisch): 
set "UMF=A"
if "%NETZ%"=="" set /p UMF=Automatisch: A = alle bekannten Netze (Netzwerkkarten, AD-Standorte, DHCP, Routen), L = nur eigene Netze [A]: 
set "LOC=$false"
if /i "%UMF%"=="L" set "LOC=$true"
set "FMT=Html,Pdf,Csv"
set /p FMT=Formate (Html,Pdf,Csv,Json) [Html,Pdf,Csv]: 
if "%NETZ%"=="" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Get-DUDomainDoc -NoNetworkScan:%NS% -LocalNetworksOnly:%LOC% | Out-Null; Export-DUDomainDoc -Format ('%FMT%' -split '\s*,\s*') -Open | Select-Object FullName"
) else (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Get-DUDomainDoc -NoNetworkScan:%NS% -Subnet ('%NETZ%' -split '\s*,\s*') | Out-Null; Export-DUDomainDoc -Format ('%FMT%' -split '\s*,\s*') -Open | Select-Object FullName"
)
pause
