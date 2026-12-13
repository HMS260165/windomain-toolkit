@echo off
rem DomainUpdate - Drucker-Korrektur: Korrektur zu einem Pruefpunkt der letzten Druckerpruefung (Vorschau, Rueckfrage, Sicherung).
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
%PS% "%MOD% Get-DUPrinterHealth -Cached | Where-Object { $_.Fix } | Format-Table Id, Server, Objekt, Ampel, Pruefung, FixText -AutoSize"
echo P03 = im AD veroeffentlichen, S03/P04 = Druckprotokoll an, P10 = alte Auftraege loeschen, S02 = Point and Print, S04 = ungenutzte Treiber, S01 = Spooler auf DC aus (Haertung)
set "ID="
set /p ID=Pruefpunkt (Id): 
if "%ID%"=="" goto end
set "TG="
set /p TG=Nur bestimmte? Leer = alle mit diesem Befund, sonst SERVER oder SERVER\Drucker mit Komma: 
set "CMD=Invoke-DUPrinterHealthFix -Id '%ID%'"
if not "%TG%"=="" set "CMD=Invoke-DUPrinterHealthFix -Id '%ID%' -Target ('%TG%' -split '\s*,\s*')"
%PS% "%MOD% %CMD% -WhatIf"
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% $r = %CMD% -Confirm:$false; $r.Steps; if ($r.Errors) { 'FEHLER:'; $r.Errors }; if ($r.Backup) { 'Sicherung (rueckgaengig mit Restore-DUPrinterHealthFix -Path): ' + $r.Backup }"
:end
pause
