@echo off
rem Lokal-Update-Tool - Netzwerk scannen (Ping, Namen, MAC-Hersteller, offene Standard-Ports, SNMP nur lesend) und als Netzwerkplan (HTML/PDF) oeffnen.
rem Aendert nichts und meldet sich an keinem Geraet an. Grafisch mit Zoom und Klick auf Geraete: Oberflaeche, Menue Netzwerk.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
set "NETZ="
set /p NETZ=Netze fuer den Scan (z.B. 192.168.1.0/24, mehrere mit Komma, Enter = Netze dieses Computers): 
echo Scanne das Netzwerk, das dauert einige Minuten ...
if "%NETZ%"=="" (
    %PS% "%MOD% $d = Get-DUDomainDoc; $d.Network | Sort-Object { [version]$_.IP } | Format-Table IP, Name, Type, Vendor, Model -AutoSize; if (@($d.Changes).Count) { 'Aenderungen seit dem letzten Scan:'; $d.Changes | Format-Table Kind, IP, Name, Vendor, Detail -AutoSize -Wrap }"
) else (
    %PS% "%MOD% $d = Get-DUDomainDoc -Subnet ('%NETZ%' -split '\s*,\s*'); $d.Network | Sort-Object { [version]$_.IP } | Format-Table IP, Name, Type, Vendor, Model -AutoSize; if (@($d.Changes).Count) { 'Aenderungen seit dem letzten Scan:'; $d.Changes | Format-Table Kind, IP, Name, Vendor, Detail -AutoSize -Wrap }"
)
set "R=J"
set /p R=Netzwerkplan (HTML/PDF) erstellen und oeffnen? J/N [J]: 
if /i not "%R%"=="N" %PS% "%MOD% Export-DUNetworkMap -Format Html,Pdf -Open | Format-List FullName"
pause
