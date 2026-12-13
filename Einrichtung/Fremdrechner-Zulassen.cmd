@echo off
rem DomainUpdate - AUF DEM UPDATE-SERVER: Rechner ausserhalb der Domaene (oder per IP) zulassen.
rem Traegt TrustedHosts ein (vorhandene Eintraege bleiben), speichert Zugangsdaten eines lokalen Admins verschluesselt
rem und testet die WinRM-Verbindung. Gegenstueck am Rechner: Tools\Rechner-Einrichten.cmd
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
echo.
echo  Z = Rechner zulassen (TrustedHosts + Zugangsdaten + Test)
echo  L = gespeicherte Zugangsdaten anzeigen
echo  E = Zugangsdaten eines Rechners entfernen
set "MODE=Z"
set /p MODE=Auswahl [Z]: 
if /i "%MODE%"=="L" goto list
set "PCS="
set /p PCS=Rechner (Name oder IP, mehrere mit Komma): 
if "%PCS%"=="" goto abbruch
if /i "%MODE%"=="E" goto remove
echo.
echo Gleich oeffnet sich ein Anmeldefenster: lokalen Administrator des Rechners angeben (z. B. RECHNER\Administrator).
set "OK=N"
set /p OK=Rechner %PCS% jetzt zulassen? J/N [N]: 
if /i not "%OK%"=="J" goto abbruch
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Set-DUComputerCredential -ComputerName ('%PCS%' -split '\s*,\s*') | Format-Table -AutoSize -Wrap"
goto ende
:list
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Get-DUComputerCredential | Format-Table -AutoSize; 'TrustedHosts: ' + (Get-Item WSMan:\localhost\Client\TrustedHosts).Value"
goto ende
:remove
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Remove-DUComputerCredential -ComputerName ('%PCS%' -split '\s*,\s*')"
goto ende
:abbruch
echo Abgebrochen.
:ende
pause
