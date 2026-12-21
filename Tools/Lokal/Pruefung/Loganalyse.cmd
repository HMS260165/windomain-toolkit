@echo off
rem Lokal-Update-Tool - Loganalyse: Ereignisprotokolle dieses Computers nach Regeln auswerten, Ereignisse suchen. Aendert nichts.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo A = Ereignisprotokolle auswerten (Datentraeger, Abstuerze, Dienste, Updates, Anmeldungen, Virenschutz)
echo S = Ereignisse suchen (Text oder Ereignis-Id)
echo B = Bericht der letzten Analyse (HTML/CSV)
set "MODE=A"
set /p MODE=Auswahl [A]: 
if /i "%MODE%"=="B" %PS% "%MOD% $d = Export-DULogAnalysisReport -Cached; Start-Process (Join-Path $d.FullName 'Loganalyse.html'); $d.FullName"
if /i "%MODE%"=="S" goto suche
if /i not "%MODE%"=="A" goto end
set "DAYS=7"
set /p DAYS=Zeitraum in Tagen [7]: 
%PS% "%MOD% Get-DULogAnalysis -Days %DAYS% | Format-Table Ampel, Id, Pruefung, Anzahl, Details, Empfehlung -AutoSize -Wrap"
goto end
:suche
set "LOGS=System, Application"
set /p LOGS=Protokolle mit Komma [System, Application]: 
set "Q="
set /p Q=Suchbegriff oder Ereignis-Ids mit Komma (leer = alle Fehler): 
set "H=24"
set /p H=Zeitraum in Stunden [24]: 
set "F=-Level Kritisch, Fehler"
if not "%Q%"=="" set "F=-Text '%Q%'"
echo %Q%| findstr /r "^[0-9][0-9, ]*$" >nul && set "F=-Id ('%Q%' -split '\s*,\s*' | ForEach-Object { [int]$_ })"
%PS% "%MOD% Search-DUEventLog -LogName ('%LOGS%' -split '\s*,\s*') %F% -Hours %H% -MaxEvents 300 | Format-Table Zeit, Ebene, Quelle, Id, Meldung -AutoSize -Wrap"
:end
pause
