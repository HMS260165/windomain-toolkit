@echo off
rem DomainUpdate - Temp-Ordner auf Geraeten leeren (Dateien aelter als TempDays, Standard 7 Tage). Erst Vorschau, dann Rueckfrage.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
set "PC="
set /p PC=Geraete (Namen mit Komma): 
if "%PC%"=="" goto end
%PS% "%MOD% Get-DUDeviceHealth -ComputerName ('%PC%' -split '\s*,\s*') | Where-Object Id -eq 'G04' | Format-Table Computer, Wert -AutoSize -Wrap"
set "CMD=Invoke-DUDeviceHealthFix -Id 'G04' -ComputerName ('%PC%' -split '\s*,\s*')"
%PS% "%MOD% %CMD% -WhatIf"
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% $r = %CMD% -Confirm:$false; $r.Steps; if ($r.Errors) { 'FEHLER:'; $r.Errors }"
:end
pause
