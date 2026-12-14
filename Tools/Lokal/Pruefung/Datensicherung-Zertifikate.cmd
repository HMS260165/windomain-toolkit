@echo off
rem Lokal-Update-Tool - Datensicherung (Dateiversionsverlauf, Windows-Sicherung, OneDrive, Veeam, Schattenkopien) und ablaufende Zertifikate pruefen. Aendert nichts.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo Datensicherung:
%PS% "%MOD% Get-DUBackupHealth | Format-Table Ampel, Pruefung, Wert, Empfehlung -AutoSize -Wrap"
echo.
echo Zertifikate (nur Hinweise, gruene ausgeblendet):
%PS% "%MOD% Get-DUCertificateHealth | Where-Object Ampel -notlike 'Gr*' | Format-Table Ampel, Quelle, Name, Ablauf, Tage, Empfehlung -AutoSize -Wrap"
pause
