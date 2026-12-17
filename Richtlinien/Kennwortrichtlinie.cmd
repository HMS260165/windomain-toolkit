@echo off
rem DomainUpdate - Kennwort- und Sperrrichtlinie pruefen (Microsoft-Baseline oder BSI-Orientierung) und optional setzen.
rem Setzen: Default Domain Policy (vorher Sicherung) + sofort am Domaenenobjekt. PSO fuer Administratoren optional.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo P = pruefen (Microsoft-Baseline)
echo B = pruefen (Orientierung BSI)
echo M = Microsoft-Empfehlung fuer die Domaene uebernehmen (Vorschau + Rueckfrage)
echo S = BSI-Orientierung fuer die Domaene uebernehmen (Vorschau + Rueckfrage)
echo E = eigene Werte: einzeln abfragen (vorbelegt mit Ihren gespeicherten, sonst den aktuellen), pruefen, uebernehmen (Vorschau + Rueckfrage)
echo G = Ihre gespeicherten Werte: pruefen und erneut setzen (Vorschau + Rueckfrage)
echo A = PSO fuer Administratoren anlegen (Laenge 16, Sperre nach 5 Versuchen)
echo R = Richtlinien und PSOs anzeigen
set "MODE=P"
set /p MODE=Auswahl [P]: 
set "CMD="
if /i "%MODE%"=="P" %PS% "%MOD% Test-DUPasswordPolicy -Profile Microsoft | Format-Table Richtlinie, Einstellung, Ist, Empfehlung, Bewertung, Hinweis -AutoSize -Wrap"
if /i "%MODE%"=="B" %PS% "%MOD% Test-DUPasswordPolicy -Profile BSI | Format-Table Richtlinie, Einstellung, Ist, Empfehlung, Bewertung, Hinweis -AutoSize -Wrap"
if /i "%MODE%"=="M" set "CMD=Set-DUPasswordPolicy -Profile Microsoft"
if /i "%MODE%"=="S" set "CMD=Set-DUPasswordPolicy -Profile BSI"
if /i "%MODE%"=="A" set "CMD=New-DUPasswordPso -ForAdmins"
if /i "%MODE%"=="R" %PS% "%MOD% Get-DUPasswordPolicy | Format-List"
if /i "%MODE%"=="E" goto own
if /i "%MODE%"=="G" goto saved
if "%CMD%"=="" goto end
%PS% "%MOD% %CMD% -WhatIf | Out-Null"
call :ask
if /i "%OK%"=="J" %PS% "%MOD% %CMD% -Confirm:$false | Format-List"
:end
pause
exit /b

:own
echo Enter uebernimmt den vorbelegten Wert (Ihr gespeicherter, sonst der aktuelle). Zum Vergleich werden aktuelle, Microsoft- und BSI-Werte angezeigt.
%PS% "%MOD% $v = Read-DUPasswordPolicyValues; if (-not $v) { return }; Test-DUPasswordPolicy -Values $v | Format-Table Richtlinie, Einstellung, Ist, Empfehlung, Bewertung, Hinweis -AutoSize -Wrap; $p = Set-DUPasswordPolicy -Values $v -WhatIf; if ($p.Preview -like 'keine*') { Write-Host 'Keine Aenderung noetig.'; return }; $ok = Read-Host 'Diese Werte fuer die Domaene uebernehmen? J/N [N]'; if ($ok -match '^(j|ja)$') { Set-DUPasswordPolicy -Values $v -Confirm:$false | Format-List }"
goto end

:saved
%PS% "%MOD% $s = Get-DUPasswordSaved; if (-not $s) { Write-Host 'Noch keine Werte gespeichert - zuerst E, M oder S waehlen.'; return }; Write-Host ('Gespeichert am ' + $s.Am + ' (' + $s.Profil + ')'); Test-DUPasswordPolicy -Values $s.Werte | Format-Table Richtlinie, Einstellung, Ist, Empfehlung, Bewertung, Hinweis -AutoSize -Wrap; $p = Set-DUPasswordPolicy -Values $s.Werte -WhatIf; if ($p.Preview -like 'keine*') { Write-Host 'Domaene entspricht Ihren Werten.'; return }; $ok = Read-Host 'Ihre Werte erneut setzen? J/N [N]'; if ($ok -match '^(j|ja)$') { Set-DUPasswordPolicy -Values $s.Werte -Confirm:$false | Format-List }"
goto end

:ask
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
exit /b
