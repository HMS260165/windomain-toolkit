@echo off
rem DomainUpdate - Freigaben-Rechte aller Server pruefen (Jeder / alle Benutzer mit Schreibrechten). Nur lesen, aendert nichts.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo A = nur Auffaelligkeiten (Rot/Gelb)
echo G = alle Freigaben
echo S = fertige Skripte zu den Auffaelligkeiten in eine Datei schreiben (nicht ausfuehren)
set "MODE=A"
set /p MODE=Auswahl [A]: 
if /i "%MODE%"=="A" %PS% "%MOD% Get-DUShareAccess | Where-Object { $_.Ampel -in 'Rot','Gelb' } | Format-Table Ampel, Server, Freigabe, Pruefung, Wert -AutoSize -Wrap"
if /i "%MODE%"=="G" %PS% "%MOD% Get-DUShareAccess | Format-Table Ampel, Server, Freigabe, Pruefung, Wert -AutoSize -Wrap"
if /i "%MODE%"=="S" %PS% "%MOD% $f = Join-Path $env:USERPROFILE ('Desktop\Freigaben-Skripte_' + (Get-Date -Format yyyyMMdd) + '.ps1'); @(Get-DUShareAccess | Where-Object { $_.Ampel -in 'Rot','Gelb' -and $_.Skript } | Sort-Object Server, Freigabe -Unique | ForEach-Object Skript) -join [Environment]::NewLine | Set-Content -Path $f -Encoding UTF8; 'Gespeichert (bitte pruefen, nicht ungeprueft ausfuehren): ' + $f"
pause
