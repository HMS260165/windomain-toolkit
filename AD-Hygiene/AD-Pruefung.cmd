@echo off
rem DomainUpdate - AD-Pruefung: Zeit, Sicherung, Konten, Admins, Protokolle, DCs, DNS mit Ampel. Aendert nichts.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo AD-Pruefung laeuft (DCs und Server per WinRM) ...
%PS% "%MOD% Get-DUAdHealth | Format-Table Id, Ampel, Bereich, Pruefung, Wert, FixText -AutoSize -Wrap"
set "R=J"
set /p R=Bericht (HTML/PDF/CSV) erstellen und oeffnen? J/N [J]: 
if /i "%R%"=="J" %PS% "%MOD% Export-DUAdHealthReport -Cached -Format Html,Pdf,Csv -Open | Select-Object FullName"
echo.
echo Korrekturen (optional): AD-Korrektur.cmd
pause
