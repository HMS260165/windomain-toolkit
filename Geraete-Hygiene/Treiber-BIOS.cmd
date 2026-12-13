@echo off
rem DomainUpdate - Treiber und BIOS der Windows-Geraete pruefen; Dell: neue Treiber/BIOS suchen und optional installieren (ohne Neustart).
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
set "L=('%PC%' -split '\s*,\s*')"
%PS% "%MOD% Get-DUDriverInventory -ComputerName %L% | Format-Table Ampel, Computer, Pruefung, Wert -AutoSize -Wrap"
echo D = Dell: nach neuen Treibern/BIOS suchen (aendert nichts)
echo A = Dell: alle Dell-Updates installieren (ohne Neustart)
set "MODE="
set /p MODE=Auswahl [nichts]: 
if /i "%MODE%"=="D" %PS% "%MOD% Invoke-DUDellCommandUpdate -ComputerName %L% -Scan | ForEach-Object { $c = $_.Computer; if (@($_.Updates).Count) { $_.Updates | Select-Object @{n='Computer';e={$c}}, Name, Version, Kategorie, Dringlichkeit } else { [pscustomobject]@{ Computer = $c; Name = 'keine Updates' } } } | Format-Table -AutoSize"
if /i not "%MODE%"=="A" goto end
%PS% "%MOD% Invoke-DUDellCommandUpdate -ComputerName %L% -Apply -WhatIf"
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% Invoke-DUDellCommandUpdate -ComputerName %L% -Apply -Confirm:$false | Format-Table Computer, ExitCode, Output -AutoSize -Wrap"
:end
pause
