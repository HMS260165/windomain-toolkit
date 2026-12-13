@echo off
rem DomainUpdate - Inaktive Benutzer- und Computerkonten: Vorschlagsliste. Deaktiviert wird NUR, was Sie namentlich angeben (Vorschau, Rueckfrage, Sicherung).
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo L = Vorschlagsliste anzeigen (aendert nichts)
echo D = bestimmte Konten aus der Liste deaktivieren (Namen angeben)
echo V = von DomainUpdate deaktivierte Konten anzeigen
echo R = bestimmte davon reaktivieren
set "MODE=L"
set /p MODE=Auswahl [L]: 
set "FMT=Format-Table Vorschlag, Typ, Name, LetzteAnmeldung, TageInaktiv, Ort, Hinweis -AutoSize -Wrap"
if /i "%MODE%"=="L" %PS% "%MOD% Get-DUInactiveAccount | %FMT%"
if /i "%MODE%"=="V" %PS% "%MOD% Get-DUInactiveAccount -DisabledByTool | Format-Table Typ, Name, Beschreibung, Ort -AutoSize -Wrap"
if /i "%MODE%"=="D" goto dis
if /i "%MODE%"=="R" goto ena
goto end
:dis
%PS% "%MOD% Get-DUInactiveAccount | %FMT%"
set "N="
set /p N=Zu deaktivierende Konten (Namen mit Komma, leer = abbrechen): 
if "%N%"=="" goto end
set "SEL=Get-DUInactiveAccount | Where-Object { ('%N%' -split '\s*,\s*') -contains $_.Name }"
%PS% "%MOD% $s = @(%SEL%); if (-not $s) { 'Keiner der Namen steht in der Vorschlagsliste.' } else { $s | Format-Table Vorschlag, Typ, Name, Hinweis -AutoSize -Wrap; $s | Disable-DUInactiveAccount -WhatIf }"
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% %SEL% | Disable-DUInactiveAccount -Confirm:$false | Format-Table Dn, Ergebnis -AutoSize -Wrap"
goto end
:ena
%PS% "%MOD% Get-DUInactiveAccount -DisabledByTool | Format-Table Typ, Name, Beschreibung -AutoSize -Wrap"
set "N="
set /p N=Zu reaktivierende Konten (Namen mit Komma, leer = abbrechen): 
if "%N%"=="" goto end
set "SEL=Get-DUInactiveAccount -DisabledByTool | Where-Object { ('%N%' -split '\s*,\s*') -contains $_.Name }"
%PS% "%MOD% %SEL% | Enable-DUInactiveAccount -MoveBack -WhatIf"
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% %SEL% | Enable-DUInactiveAccount -MoveBack -Confirm:$false | Format-Table Dn, Ergebnis -AutoSize -Wrap"
:end
pause
