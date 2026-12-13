@echo off
rem DomainUpdate - MAC-Tabelle fuer Aufwecken/Neustart anzeigen, als CSV exportieren oder importieren. Als Administrator.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
echo  1 = anzeigen
echo  2 = als CSV exportieren (Desktop\MAC-Tabelle.csv)
echo  3 = CSV importieren (Spalten ComputerName;Mac;IP;Prefix;Note)
echo  4 = vom DHCP-Server einlesen (ohne RSAT: per WinRM auf dem DHCP-Server)
echo  5 = per Netzwerk (ARP) fuer bestimmte Computer
set "CH=1"
set /p CH=Auswahl [1]: 
if "%CH%"=="2" goto exp
if "%CH%"=="3" goto imp
if "%CH%"=="4" goto dhcp
if "%CH%"=="5" goto arp
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Get-DUMacTable | Format-Table ComputerName,Mac,IP,Prefix,Source,Updated,Note -AutoSize"
goto end
:exp
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Export-DUMacTable -Path ([Environment]::GetFolderPath('Desktop') + '\MAC-Tabelle.csv') | Select-Object FullName"
goto end
:imp
set "CSV="
set /p CSV=Pfad zur CSV-Datei: 
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Import-DUMacTable -Path '%CSV%'"
goto end
:dhcp
set "DHCP="
set /p DHCP=DHCP-Server (Name oder IP): 
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Update-DUMacTableFromDhcp -DhcpServer '%DHCP%'"
goto end
:arp
set "PCS="
set /p PCS=Computer (mehrere mit Komma): 
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Update-DUMacTableFromNeighbor -ComputerName ('%PCS%' -split '\s*,\s*') | Out-Null"
:end
pause
