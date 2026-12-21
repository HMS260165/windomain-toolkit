@echo off
rem WinDomain Toolkit - Loganalyse: Ereignisprotokolle der Arbeitsstationen und Server nach Regeln auswerten, Ereignisse suchen. Nur lesen, aendert nichts.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo A = Loganalyse: Computer auswerten (Datentraeger, Abstuerze, Dienste, Updates, Domaene, Anmeldungen, Virenschutz, AD)
echo L = letztes Ergebnis anzeigen
echo S = Ereignisse suchen (Text oder Ereignis-Id)
echo B = Bericht der letzten Analyse (HTML/CSV)
echo R = Regeln anzeigen (L01-L34 mit Schwellen Gelb/Rot)
set "MODE=A"
set /p MODE=Auswahl [A]: 
if /i "%MODE%"=="L" %PS% "%MOD% Get-DULogAnalysis -Cached | Format-Table Computer, Ampel, Id, Pruefung, Anzahl, Details -AutoSize -Wrap"
if /i "%MODE%"=="B" %PS% "%MOD% $d = Export-DULogAnalysisReport -Cached; Start-Process (Join-Path $d.FullName 'Loganalyse.html'); $d.FullName"
if /i "%MODE%"=="R" %PS% "%MOD% Get-DULogRule | Format-Table Id, Bereich, Pruefung, Rolle, Gelb, Rot, Aktiv -AutoSize -Wrap"
if /i "%MODE%"=="A" goto analyse
if /i "%MODE%"=="S" goto suche
goto end
:analyse
set "PCS="
set /p PCS=Computer mit Komma (leer = alle Computer aus dem AD): 
set "DAYS=7"
set /p DAYS=Zeitraum in Tagen [7]: 
set "T="
if not "%PCS%"=="" set "T=-ComputerName ('%PCS%' -split '\s*,\s*')"
%PS% "%MOD% Get-DULogAnalysis %T% -Days %DAYS% | Where-Object { $_.Ampel -ne 'Info' -or $_.Id -eq 'L00' } | Format-Table Computer, Ampel, Id, Pruefung, Anzahl, Details -AutoSize -Wrap"
goto end
:suche
set "PCS=%COMPUTERNAME%"
set /p PCS=Computer mit Komma [%COMPUTERNAME%]: 
set "LOGS=System, Application"
set /p LOGS=Protokolle mit Komma [System, Application]: 
set "Q="
set /p Q=Suchbegriff oder Ereignis-Ids mit Komma (leer = alle Fehler): 
set "H=24"
set /p H=Zeitraum in Stunden [24]: 
set "F=-Level Kritisch, Fehler"
if not "%Q%"=="" set "F=-Text '%Q%'"
echo %Q%| findstr /r "^[0-9][0-9, ]*$" >nul && set "F=-Id ('%Q%' -split '\s*,\s*' | ForEach-Object { [int]$_ })"
%PS% "%MOD% Search-DUEventLog -ComputerName ('%PCS%' -split '\s*,\s*') -LogName ('%LOGS%' -split '\s*,\s*') %F% -Hours %H% -MaxEvents 300 | Format-Table Computer, Zeit, Ebene, Quelle, Id, Meldung -AutoSize -Wrap"
:end
pause
