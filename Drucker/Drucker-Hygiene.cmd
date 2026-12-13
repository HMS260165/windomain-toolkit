@echo off
rem DomainUpdate - Druckerhygiene: Druckserver und Drucker pruefen (Benennung, AD, Nutzung, Treiber, Firmware, Luecken). Aendert nichts.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo P = neu pruefen (Druckserver aus Printers.Servers bzw. AD)
echo L = letzte Pruefung anzeigen
echo R = Bericht (HTML/PDF/CSV)
set "MODE=P"
set /p MODE=Auswahl [P]: 
if /i "%MODE%"=="P" goto check
if /i "%MODE%"=="L" %PS% "%MOD% Get-DUPrinterHealth -Cached | Format-Table Ampel, Server, Objekt, Id, Pruefung, Wert -AutoSize -Wrap"
if /i "%MODE%"=="R" %PS% "%MOD% Export-DUPrinterHealthReport -Cached -Format Html,Pdf,Csv -Open | Select-Object FullName"
goto end
:check
set "SRV="
set /p SRV=Druckserver (leer = aus Konfiguration/AD, mehrere mit Komma): 
set "CMD=Get-DUPrinterHealth"
if not "%SRV%"=="" set "CMD=Get-DUPrinterHealth -ComputerName ('%SRV%' -split '\s*,\s*')"
%PS% "%MOD% %CMD% | Format-Table Ampel, Server, Objekt, Id, Pruefung, Wert -AutoSize -Wrap"
echo Korrekturen: Drucker-Korrektur.cmd   Bericht: Option R
:end
pause
