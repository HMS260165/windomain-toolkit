@echo off
rem DomainUpdate - Aenderungserkennung im Netzwerk: neue/unbekannte Geraete, verschwundene Geraete, IP-/Namens-/Dienstaenderungen.
rem Zeigt den Verlauf und gibt Geraete als bekannt frei (dann keine Meldung mehr).
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
echo V = Verlauf der Aenderungen anzeigen
echo B = bekannte Geraete anzeigen
echo F = Geraet freigeben (MAC oder IP)
echo O = MAC-Herstellerliste (IEEE) aktualisieren
set "MODE=V"
set /p MODE=Auswahl V/B/F/O [V]: 
if /i "%MODE%"=="B" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Get-DUKnownDevice | Sort-Object Approved, IP | Format-Table Key, IP, Name, Vendor, Type, Approved, Note, LastSeen -AutoSize"
    goto end
)
if /i "%MODE%"=="O" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Update-DUOuiList"
    goto end
)
if /i "%MODE%"=="F" goto approve
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; $c = Import-DUConfig; $f = Join-Path (Split-Path $c.Reporting.OutputPath) 'Cache\Domain\changes.csv'; if ($c.Vulnerability.CachePath) { $f = Join-Path $c.Vulnerability.CachePath 'Domain\changes.csv' }; if (Test-Path $f) { Import-Csv $f -Delimiter ';' | Select-Object -Last 100 | Format-Table Time, Kind, IP, Name, Mac, Vendor, Detail -AutoSize } else { 'Noch keine Aenderungen erfasst.' }"
goto end
:approve
set "KEY="
set /p KEY=MAC (AA-BB-CC-DD-EE-FF) oder IP des Geraets: 
if "%KEY%"=="" goto end
set "NOTE="
set /p NOTE=Notiz (optional): 
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Set-DUKnownDevice -Key '%KEY%' -Approved -Note '%NOTE%'"
:end
pause
