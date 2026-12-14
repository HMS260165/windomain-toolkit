@echo off
rem WinDomain Toolkit - Clientpruefung: kann das Toolkit diese Rechner zuverlaessig bedienen? Pruefen, reparieren, Worker per GPO verteilen.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo.
echo  P = Clients pruefen (Netz, WinRM, Rechte, SYSTEM-Testaufgabe, winget, Freigaben, Uhrzeit, Worker)
echo  L = letzte Pruefung anzeigen
echo  R = gefundene Probleme reparieren (Aufgabenplanung, Uhrzeit, haengender Lauf, winget-Quellen, Worker)
echo  W = Worker neu installieren (per WinRM, mit automatischer Wiederholung)
echo  G = Worker automatisch per Gruppenrichtlinie verteilen (ohne WinRM, repariert sich taeglich)
set "MODE=P"
set /p MODE=Auswahl [P]: 
if /i "%MODE%"=="L" goto last
if /i "%MODE%"=="R" goto repair
if /i "%MODE%"=="W" goto worker
if /i "%MODE%"=="G" goto gpo
set "PC="
set /p PC=Computer (Enter = alle aus der Konfiguration, mehrere mit Komma): 
if "%PC%"=="" (
    %PS% "%MOD% Test-DUClientReadiness | Where-Object { $_.Ampel -ne 'Gr'+[char]0xFC+'n' } | Sort-Object Computer, Id | Format-Table Computer, Ampel, Pruefung, Wert, FixText -AutoSize -Wrap"
) else (
    %PS% "%MOD% Test-DUClientReadiness -ComputerName ('%PC%' -split '\s*,\s*') | Where-Object { $_.Ampel -ne 'Gr'+[char]0xFC+'n' } | Sort-Object Computer, Id | Format-Table Computer, Ampel, Pruefung, Wert, FixText -AutoSize -Wrap"
)
echo Leer = alles in Ordnung. Abhilfe je Punkt: L, Spalte Hinweis.
goto end
:last
%PS% "%MOD% Test-DUClientReadiness -Cached | Where-Object { $_.Ampel -ne 'Gr'+[char]0xFC+'n' } | Sort-Object Computer, Id | Format-List Computer, Ampel, Pruefung, Wert, Hinweis, FixText"
goto end
:repair
%PS% "%MOD% Test-DUClientReadiness -Cached | Where-Object { $_.Fix -and $_.Ampel -in 'Rot','Gelb' } | Format-Table Computer, Ampel, Pruefung, FixText -AutoSize"
set "PC="
set /p PC=Computer reparieren (mehrere mit Komma): 
if "%PC%"=="" goto end
%PS% "%MOD% Repair-DUClient -ComputerName ('%PC%' -split '\s*,\s*') -WhatIf"
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% Repair-DUClient -ComputerName ('%PC%' -split '\s*,\s*') -Confirm:$false | Format-List ComputerName, Ok, Steps, Errors"
goto end
:worker
set "PC="
set /p PC=Computer (mehrere mit Komma): 
if "%PC%"=="" goto end
set "OK=N"
set /p OK=Worker auf %PC% neu installieren? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% Install-DUWorker -ComputerName ('%PC%' -split '\s*,\s*') -Force | Format-List ComputerName, Action, Version, Error, Hint"
goto end
:gpo
set "OU="
set /p OU=OU mit den Clients (z. B. OU=Computer,DC=contoso,DC=local): 
if "%OU%"=="" goto end
%PS% "%MOD% Enable-DUWorkerGpo -TargetOU '%OU%' -WhatIf"
set "OK=N"
set /p OK=GPO 'DomainUpdate - Worker verteilen' anlegen und verknuepfen? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% Enable-DUWorkerGpo -TargetOU '%OU%' -Confirm:$false | Format-List"
:end
pause
