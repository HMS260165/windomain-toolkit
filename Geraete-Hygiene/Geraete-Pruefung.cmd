@echo off
rem DomainUpdate - Geraete-Hygiene: Arbeitsstationen und Server per WinRM pruefen (Ampel, Empfehlung, Herstellerlink). Aendert nichts.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
set "PC="
set /p PC=Geraete (Namen mit Komma, leer = alle Computer aus dem AD): 
set "CMD=Get-DUDeviceHealth"
if not "%PC%"=="" set "CMD=Get-DUDeviceHealth -ComputerName ('%PC%' -split '\s*,\s*')"
%PS% "%MOD% %CMD% | Where-Object { $_.Ampel -in 'Rot','Gelb' } | Format-Table Computer, Id, Ampel, Pruefung, Wert, FixText -AutoSize -Wrap"
echo.
echo Oben nur Rot/Gelb. Alles mit Infos und Links: Get-DUDeviceHealth -Cached ^| Format-List
set "R=N"
set /p R=Bericht (HTML/PDF/CSV) erstellen und oeffnen? J/N [N]: 
if /i "%R%"=="J" %PS% "%MOD% Export-DUDeviceHealthReport -Cached -Format Html,Pdf,Csv -Open | Format-List FullName"
pause
