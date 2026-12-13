@echo off
rem DomainUpdate - Geraete-Korrektur: Korrektur zu einem Pruefpunkt der letzten Geraetepruefung (Vorschau, Rueckfrage, Sicherung der alten Werte).
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
%PS% "%MOD% Get-DUDeviceHealth -Cached | Where-Object { $_.Fix -and $_.Fix -ne 'Laps' } | Format-Table Id, Computer, Ampel, Pruefung, FixText -AutoSize"
echo Nur Punkte mit automatischer Korrektur. Haertung = optional, erst an einzelnen Geraeten testen. LAPS: LAPS-Einrichten.cmd
set "ID="
set /p ID=Pruefpunkt (Id, z. B. G04 = Temp leeren): 
if "%ID%"=="" goto end
set "PC="
set /p PC=Nur bestimmte Geraete? Leer = alle mit diesem Befund, sonst Namen mit Komma: 
set "CMD=Invoke-DUDeviceHealthFix -Id '%ID%'"
if not "%PC%"=="" set "CMD=Invoke-DUDeviceHealthFix -Id '%ID%' -ComputerName ('%PC%' -split '\s*,\s*')"
%PS% "%MOD% %CMD% -WhatIf"
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% $r = %CMD% -Confirm:$false; $r.Steps; if ($r.Errors) { 'FEHLER:'; $r.Errors }; if ($r.Reboot) { 'Wirksam nach Neustart: ' + ($r.Reboot -join ', ') }; if ($r.Backup) { 'Sicherung (rueckgaengig mit Restore-DUDeviceHealthFix -Path): ' + $r.Backup }"
:end
pause
