@echo off
rem Lokal-Update-Tool - Sicherheitsvorlagen (Defender, Microsoft 365 Apps, Edge, Chrome) lokal pruefen und optional setzen. Vorher Sicherung.
rem Eigene Werte werden gespeichert (Config\Sicherheitswerte.json), sind Massstab der Pruefung und werden beim erneuten Setzen verwendet.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
set "LV=E"
set /p LV=Ebene: B = Basis, E = Empfohlen, S = Streng [E]: 
set "LEVEL=Empfohlen"
if /i "%LV%"=="B" set "LEVEL=Basis"
if /i "%LV%"=="S" set "LEVEL=Streng"
%PS% "%MOD% Test-DULocalBaseline -Level %LEVEL% | Format-Table Id, Produkt, Einstellung, Status, Ist, Soll, Quelle -AutoSize -Wrap"
echo.
echo Setzen (mit Ihren eigenen Werten, sonst Empfehlung): D = Defender, O = Office (Microsoft 365 Apps), E = Edge, C = Chrome
echo W = eigenen Wert festlegen (nur merken), Z = eigenen Wert entfernen (wieder Empfehlung), F = Produkt ERNEUT setzen (auch bereits gesetzte)
echo nichts = beenden
set "P="
set /p P=Auswahl [nichts]: 
set "FORCE="
if /i "%P%"=="W" goto own
if /i "%P%"=="Z" goto reset
if /i "%P%"=="F" (
    set "FORCE=-Force"
    set /p P=Produkt D/O/E/C: 
)
set "PROD="
if /i "%P%"=="D" set "PROD=Defender"
if /i "%P%"=="O" set "PROD=Office"
if /i "%P%"=="E" set "PROD=Edge"
if /i "%P%"=="C" set "PROD=Chrome"
if not defined PROD goto ende
%PS% "%MOD% $r = Set-DULocalBaseline -Product %PROD% -Level %LEVEL% %FORCE% -WhatIf; $r.Preview; if ($r.Hint) { ''; 'Hinweis:'; $r.Hint }"
echo.
set "OK=N"
set /p OK=So setzen? J/N [N]: 
if /i not "%OK%"=="J" goto abbruch
%PS% "%MOD% $r = Set-DULocalBaseline -Product %PROD% -Level %LEVEL% %FORCE% -Confirm:$false; ''; 'Gesetzt: ' + $r.Count + ', Sicherung: ' + $r.Backup + '  (rueckgaengig: Restore-DULocalBaseline -Path <Sicherung>)'"
goto ende
:own
set "ID="
set /p ID=Id der Einstellung (z. B. DEF31, mehrere mit Komma): 
if "%ID%"=="" goto ende
set "VAL="
set /p VAL=Ihr Wert: 
if "%VAL%"=="" goto ende
%PS% "%MOD% Set-DUSecurityValue -Area Lokal -Id ('%ID%' -split '\s*,\s*') -Value '%VAL%' -Confirm:$false | Format-Table Id, Einstellung, Wert, Empfohlen -AutoSize -Wrap; Write-Host 'Gemerkt. Zum Setzen diese Datei erneut starten.'"
goto ende
:reset
%PS% "%MOD% Get-DUSecurityValue -Area Lokal | Format-Table Id, Produkt, Einstellung, Wert, Empfohlen -AutoSize -Wrap"
set "ID="
set /p ID=Id (mehrere mit Komma), deren eigener Wert entfernt wird: 
if "%ID%"=="" goto ende
%PS% "%MOD% Set-DUSecurityValue -Area Lokal -Id ('%ID%' -split '\s*,\s*') -Reset -Confirm:$false | Out-Null; Write-Host 'Entfernt - Massstab ist wieder die Empfehlung.'"
goto ende
:abbruch
echo Abgebrochen.
:ende
pause
