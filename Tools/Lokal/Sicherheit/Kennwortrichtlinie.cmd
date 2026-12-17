@echo off
rem Lokal-Update-Tool - lokale Kennwort- und Sperrrichtlinie pruefen (Microsoft-Empfehlung oder BSI-Orientierung) und optional setzen.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
set "PR=M"
set /p PR=Vergleich mit M = Microsoft, B = BSI, E = eigene Werte eingeben/aendern, G = Ihre gespeicherten Werte [M]: 
set "PROF=Microsoft"
if /i "%PR%"=="B" set "PROF=BSI"
if /i "%PR%"=="E" goto own
if /i "%PR%"=="G" goto saved
%PS% "%MOD% Test-DULocalPasswordPolicy -Profile %PROF% | Format-Table Bewertung, Einstellung, Ist, Empfehlung, Hinweis -AutoSize -Wrap"
echo.
%PS% "%MOD% (Set-DULocalPasswordPolicy -Profile %PROF% -WhatIf).Preview"
echo.
set "OK=N"
set /p OK=Lokale Richtlinie auf %PROF% setzen (alte wird gesichert)? J/N [N]: 
if /i not "%OK%"=="J" goto abbruch
%PS% "%MOD% $r = Set-DULocalPasswordPolicy -Profile %PROF% -Confirm:$false; 'Gesetzt: ' + $r.Changed + ', Sicherung: ' + $r.Backup"
goto ende
:own
echo Enter uebernimmt den vorbelegten Wert (Ihr gespeicherter, sonst der aktuelle).
%PS% "%MOD% $v = Read-DUPasswordPolicyValues -Local; if (-not $v) { return }; Test-DULocalPasswordPolicy -Values $v | Format-Table Bewertung, Einstellung, Ist, Empfehlung, Hinweis -AutoSize -Wrap; $p = Set-DULocalPasswordPolicy -Values $v -WhatIf; $p.Preview; $ok = Read-Host 'Diese Werte setzen und merken? J/N [N]'; if ($ok -match '^(j|ja)$') { $r = Set-DULocalPasswordPolicy -Values $v -Confirm:$false; 'Gesetzt: ' + $r.Changed + ', Sicherung: ' + $r.Backup }"
goto ende
:saved
%PS% "%MOD% $s = Get-DUPasswordSaved -Area LokalKennwort; if (-not $s) { Write-Host 'Noch keine Werte gespeichert - zuerst E waehlen.'; return }; Write-Host ('Gespeichert am ' + $s.Am + ' (' + $s.Profil + ')'); Test-DULocalPasswordPolicy -Values $s.Werte | Format-Table Bewertung, Einstellung, Ist, Empfehlung, Hinweis -AutoSize -Wrap; $p = Set-DULocalPasswordPolicy -Values $s.Werte -WhatIf; $p.Preview; if ($p.Preview -like 'keine*') { return }; $ok = Read-Host 'Ihre Werte erneut setzen? J/N [N]'; if ($ok -match '^(j|ja)$') { $r = Set-DULocalPasswordPolicy -Values $s.Werte -Confirm:$false; 'Gesetzt: ' + $r.Changed + ', Sicherung: ' + $r.Backup }"
goto ende
:abbruch
echo Abgebrochen.
:ende
pause
