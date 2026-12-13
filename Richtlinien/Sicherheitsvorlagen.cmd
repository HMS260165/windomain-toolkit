@echo off
rem DomainUpdate - Sicherheitsvorlagen per GPO: Microsoft Defender, Microsoft 365 Apps, Microsoft Edge, Google Chrome.
rem Prueft alle GPOs (Bestand), zeigt Soll/Ist mit Herstellerlink und setzt Empfehlungen mit Vorschau, Rueckfrage und Sicherung.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo Ebene: B = Basis, E = Empfohlen, S = Streng
set "LV=E"
set /p LV=Ebene [E]: 
set "LEVEL=Empfohlen"
if /i "%LV%"=="B" set "LEVEL=Basis"
if /i "%LV%"=="S" set "LEVEL=Streng"
echo.
echo P = pruefen (alle Produkte, Soll/Ist aus allen GPOs)
echo V = Vorschlag einzeln durchgehen (Erlaeuterung, J/N/eigener Wert je Einstellung)
echo D = Microsoft Defender setzen
echo O = Microsoft 365 Apps setzen
echo E = Microsoft Edge setzen
echo C = Google Chrome setzen
echo A = ADMX-Vorlagen im Zentralspeicher pruefen (mit Download-Links)
echo I = ADMX-Vorlagen aus einem Ordner in den Zentralspeicher kopieren
set "MODE=P"
set /p MODE=Auswahl [P]: 
set "CMD="
if /i "%MODE%"=="P" %PS% "%MOD% Test-DUGpoBaseline -Level %LEVEL% | Sort-Object Produkt, Status | Format-Table Produkt, Id, Status, Einstellung, Ist, Soll, GPO -AutoSize -Wrap; Write-Host 'Links je Einstellung: Test-DUGpoBaseline | Format-List Einstellung, Begruendung, Doku'"
if /i "%MODE%"=="V" %PS% "%MOD% Invoke-DUGpoBaselineInteractive -Level %LEVEL%"
if /i "%MODE%"=="A" %PS% "%MOD% Test-DUAdmxStore | Format-Table Vorlage, Datei, Vorhanden, Hinweis, Download -AutoSize -Wrap"
if /i "%MODE%"=="D" set "CMD=Set-DUGpoBaseline -Product Defender -Level %LEVEL%"
if /i "%MODE%"=="O" set "CMD=Set-DUGpoBaseline -Product Office -Level %LEVEL%"
if /i "%MODE%"=="E" set "CMD=Set-DUGpoBaseline -Product Edge -Level %LEVEL%"
if /i "%MODE%"=="C" set "CMD=Set-DUGpoBaseline -Product Chrome -Level %LEVEL%"
if /i "%MODE%"=="I" goto admx
if "%CMD%"=="" goto end
%PS% "%MOD% %CMD% -WhatIf | Format-List GpoName, New, Count, Preview, Warning"
call :ask
if /i "%OK%"=="J" %PS% "%MOD% %CMD% -Confirm:$false | Format-List"
goto end
:admx
set "DIR="
set /p DIR=Ordner mit den entpackten ADMX-Dateien: 
if "%DIR%"=="" goto end
set "CMD=Install-DUAdmx -Folder '%DIR%'"
%PS% "%MOD% %CMD% -WhatIf | Format-List"
call :ask
if /i "%OK%"=="J" %PS% "%MOD% %CMD% -Confirm:$false | Format-List"
:end
pause
exit /b

:ask
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
exit /b
