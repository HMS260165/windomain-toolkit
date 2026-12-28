@echo off
rem WinDomain Toolkit - einzelne Dinge aus einer AD-Kopie zurueckholen (Gruppenrichtlinien, DNS, Benutzer, Gruppen, OUs, Anmeldeskripte)
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
echo Vergleicht eine AD-Kopie mit dem heutigen Stand. Erst nach Auswahl, Vorschau und Rueckfrage wird etwas geaendert.
echo Sind ALLE Domaenencontroller ausgefallen, hilft das nicht. Dann braucht es deren Abbild- oder Systemstatus-Sicherung.
echo.
set "DU_DC="
set /p DU_DC=Domaenencontroller mit der AD-Kopie (leer = automatisch, PDC-Emulator): 
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Restore-DUAdBackupInteractive -ComputerName ([string]$env:DU_DC).Trim()"
pause
