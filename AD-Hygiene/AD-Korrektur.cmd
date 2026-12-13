@echo off
rem DomainUpdate - AD-Korrektur: Korrektur zu einem Pruefpunkt der letzten AD-Pruefung (Vorschau, Rueckfrage, Sicherung).
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
%PS% "%MOD% Get-DUAdHealth -Cached | Where-Object Fix | Format-Table Id, Ampel, Pruefung, Wert, Anzahl -AutoSize"
echo Nur Punkte mit automatischer Korrektur sind aufgefuehrt. Vorher ggf. AD-Pruefung.cmd ausfuehren.
set "ID="
set /p ID=Pruefpunkt (Id, z. B. K1): 
if "%ID%"=="" goto end
%PS% "%MOD% Get-DUAdHealth -Cached | Where-Object Id -eq '%ID%' | ForEach-Object { $_.Objekte } | Select-Object -First 50"
set "T="
echo Hinweis: Inaktive Konten (K1/K2) nur mit Namen - besser Benutzer\Inaktive-Konten.cmd.
set /p T=Nur bestimmte Objekte? Leer = alle betroffenen, sonst Namen mit Komma (z. B. alt.benutzer, ALT-PC): 
set "CMD=Invoke-DUAdHealthFix -Id '%ID%'"
if not "%T%"=="" set "CMD=Invoke-DUAdHealthFix -Id '%ID%' -Target ('%T%' -split '\s*,\s*')"
%PS% "%MOD% %CMD% -WhatIf"
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% $r = %CMD% -Confirm:$false; $r.Steps; if ($r.Errors) { 'FEHLER:'; $r.Errors }; if ($r.Backup) { 'Sicherung: ' + $r.Backup }"
:end
pause
