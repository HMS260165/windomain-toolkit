@echo off
rem WinDomain Toolkit - Freigaben: Windows-Funktionsupdates (z. B. Windows 11 26H2) und neue Hauptversionen von winget-Paketen genehmigen, zurueckstellen oder sperren.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
set "LIST=Get-DUApproval | Format-Table Key, Typ, Id, Version, Gilt, Bereich, Reason -AutoSize -Wrap"
echo L = Freigaben und offene Anfragen anzeigen (aendert nichts)
echo V = Windows-Version und Zielversion je Computer (aendert nichts)
echo G = genehmigen
echo Z = zurueckstellen bis Datum (danach automatisch genehmigt)
echo S = sperren
echo E = Freigabe entfernen (danach gilt wieder: Freigabe noetig)
set "MODE=L"
set /p MODE=Auswahl [L]: 
if /i "%MODE%"=="L" %PS% "%MOD% 'Offene Anfragen (letzter Lauf je Computer):'; Get-DUApprovalRequest | Format-Table Typ, Id, Version, VonVersion, Anzahl, Computer, Status -AutoSize -Wrap; 'Freigaben:'; %LIST%"
if /i "%MODE%"=="V" %PS% "%MOD% Get-DUWindowsVersionStatus | Format-Table Computer, Version, Ziel, Status, Build, Lauf -AutoSize -Wrap"
if /i "%MODE%"=="G" goto set
if /i "%MODE%"=="Z" goto set
if /i "%MODE%"=="S" goto set
if /i "%MODE%"=="E" goto del
goto end
:set
set "ST=%MODE%"
set "T=W"
set /p T=W = Windows-Funktionsupdate, P = winget-Paket [W]: 
set "ID="
set "VER="
if /i "%T%"=="P" goto pkg
%PS% "%MOD% 'Vorschlaege: ' + ((Get-DUFeatureVersionSuggestion -Config (Import-DUConfig)) -join ', ')"
set /p VER=Windows-Version (Format 26H2): 
if "%VER%"=="" goto end
set "TYPE=FeatureUpdate"
set "IDARG="
goto scope
:pkg
set /p ID=winget-Paket-Id (z. B. 7zip.7zip, Wildcards erlaubt): 
if "%ID%"=="" goto end
set "VER=*"
set /p VER=Neue Hauptversion (Zahl) oder * = jede [*]: 
set "TYPE=Winget"
set "IDARG=-Id '%ID%'"
:scope
set "R="
%PS% "%MOD% 'Ringe: ' + ((Import-DUConfig).Rings.List.Name -join ', ')"
set /p R=Fuer welche Ringe (Komma, leer = keine Einschraenkung): 
set "C="
set /p C=Fuer welche Computer (Komma, leer = keine Einschraenkung): 
set "D="
if /i "%ST%"=="G" set /p D=Genehmigt ab (TT.MM.JJJJ, leer = sofort): 
if /i "%ST%"=="Z" set /p D=Zurueckgestellt bis (TT.MM.JJJJ, leer = ohne Datum): 
set "WHY="
set /p WHY=Grund / Notiz (optional, ohne Anfuehrungszeichen): 
set "ARGS=-Type %TYPE% %IDARG% -Version '%VER%' -Status %ST%"
if not "%R%"=="" set "ARGS=%ARGS% -Ring ('%R%' -split '\s*,\s*')"
if not "%C%"=="" set "ARGS=%ARGS% -ComputerName ('%C%' -split '\s*,\s*')"
if not "%D%"=="" set "ARGS=%ARGS% -From '%D%'"
if not "%WHY%"=="" set "ARGS=%ARGS% -Reason '%WHY%'"
%PS% "%MOD% Set-DUApproval %ARGS% -WhatIf"
set "OK=N"
set /p OK=So speichern? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% Set-DUApproval %ARGS% -Confirm:$false; %LIST%"
goto end
:del
%PS% "%MOD% %LIST%"
set "K="
set /p K=Key der zu entfernenden Freigabe(n) (Komma, leer = abbrechen): 
if "%K%"=="" goto end
%PS% "%MOD% Remove-DUApproval -Key ('%K%' -split '\s*,\s*') -WhatIf"
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% Remove-DUApproval -Key ('%K%' -split '\s*,\s*') -Confirm:$false; %LIST%"
:end
pause
