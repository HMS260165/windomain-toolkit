@echo off
rem WinDomain Toolkit - Programm aus GitHub aktualisieren: neue Version suchen, Aenderungen anzeigen, erst nach Genehmigung installieren.
rem Konfiguration, Freigaben, Sperrliste, Zugangsdaten, Cache und Berichte bleiben unveraendert. Vorher wird gesichert.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
rem Diese Datei wird beim Update selbst ersetzt - deshalb aus einer Kopie im TEMP-Ordner weiterarbeiten
if /i not "%~1"=="/kopie" (
    copy /y "%~f0" "%TEMP%\DU-Tool-Aktualisieren.cmd" >nul
    "%TEMP%\DU-Tool-Aktualisieren.cmd" /kopie "%~dp0"
)
set "ROOT=%~2"
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%ROOT%DomainUpdate\DomainUpdate.psd1';"
echo.
%PS% "%MOD% $i = Get-DUSelfUpdate; $i | Format-List Product, Installed, Latest, UpdateAvailable, Url; if ($i.UpdateAvailable) { 'Release-Notes:'; $i.Notes }"
echo.
echo S = nur suchen (oben, aendert nichts) und beenden
echo I = neueste Version installieren (erst Vorschau, dann Rueckfrage)
echo R = letzte Aktualisierung rueckgaengig machen (Vorschau, dann Rueckfrage)
echo U = gemerkte "ueberspringen"-Version zuruecksetzen
set "MODE=S"
set /p MODE=Auswahl [S]: 
if /i "%MODE%"=="I" goto inst
if /i "%MODE%"=="R" goto undo
if /i "%MODE%"=="U" %PS% "%MOD% Set-DUSelfUpdateSkip -Version ''"
goto end
:inst
echo.
echo Vorschau (aendert nichts):
%PS% "%MOD% Install-DUSelfUpdate -WhatIf | Format-Table -AutoSize -Wrap"
set "OK=N"
set /p OK=Jetzt installieren? Konfiguration und Daten bleiben unveraendert. (J/N) [N]: 
if /i not "%OK%"=="J" goto end
%PS% "%MOD% $r = Install-DUSelfUpdate -Confirm:$false; $r | Format-List Message, From, To, Files, Backup; $r.Hints"
echo.
rem Worker-Paket mit der NEUEN Version veroeffentlichen (neuer Prozess laedt das neue Modul)
%PS% "%MOD% $e = Get-DUEdition; $c = Import-DUConfig; if (-not $e.IsLokal -and $c.Deployment.PackageShare) { exit 10 } else { exit 0 }"
if not "%errorlevel%"=="10" goto end
set "PUB=N"
set /p PUB=Client-Paket auf der Freigabe (Deployment.PackageShare) neu veroeffentlichen? Die Clients holen sich den Worker dann per GPO. (J/N) [N]: 
if /i "%PUB%"=="J" %PS% "%MOD% Publish-DUWorkerPackage | Format-Table Name, Length, LastWriteTime -AutoSize"
goto end
:undo
%PS% "%MOD% Get-DUSelfUpdateBackup | Select-Object -First 5 | Format-Table -AutoSize; Restore-DUSelfUpdate -WhatIf | Format-List"
set "OK=N"
set /p OK=Letzte Aktualisierung rueckgaengig machen? (J/N) [N]: 
if /i "%OK%"=="J" %PS% "%MOD% Restore-DUSelfUpdate -Confirm:$false | Format-List"
:end
echo.
echo Nach einer Aktualisierung die Oberflaeche neu starten. Protokoll: %ROOT%DomainUpdate\Config\Backup\selbstupdate.log
pause
exit
