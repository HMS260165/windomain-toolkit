@echo off
rem Lokal-Update-Tool - diesen Computer pruefen (Sicherheit, Betrieb, Haertung) mit Ampel, Empfehlung und Herstellerlink. Aendert nichts.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
%PS% "%MOD% Get-DUDeviceHealth | Where-Object { $_.Ampel -in 'Rot','Gelb' } | Format-Table Id, Ampel, Pruefung, Wert, FixText -AutoSize -Wrap"
echo.
echo Oben nur Rot/Gelb. Alles mit Infos und Links: Bericht.
set "R=N"
set /p R=Bericht (HTML/PDF/CSV) erstellen und oeffnen? J/N [N]: 
if /i "%R%"=="J" %PS% "%MOD% Export-DUDeviceHealthReport -Cached -Format Html,Pdf,Csv -Open | Format-List FullName"
pause
