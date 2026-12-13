@echo off
rem DomainUpdate - Benutzer loeschen: Pruefung (Systemkonten nie), Sicherung aller Attribute/Gruppen, Basisordner behalten/archivieren, AD-Papierkorb.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
%PS% "%MOD% 'AD-Papierkorb aktiviert: ' + (Test-DUAdRecycleBin)"
echo L = Benutzer loeschen
echo W = geloeschten Benutzer wiederherstellen (AD-Papierkorb)
echo P = AD-Papierkorb aktivieren (nicht rueckgaengig zu machen)
set "MODE=L"
set /p MODE=Auswahl [L]: 
if /i "%MODE%"=="W" goto restore
if /i "%MODE%"=="P" goto bin
set "U="
set /p U=Anmeldenamen (mit Komma): 
if "%U%"=="" goto end
%PS% "%MOD% Get-DUUserRemovalCheck -SamAccountName ('%U%' -split '\s*,\s*') | Format-List Login, Name, Block, Warnings, HomeDirectory"
set "H=Keep"
set /p H=Basisordner: Keep = behalten, Archive = umbenennen, Delete = loeschen [Keep]: 
set "F="
set /p F=Konten mit Warnung trotzdem loeschen? J/N [N]: 
set "X="
if /i "%F%"=="J" set "X=-Force"
set "CMD=Remove-DUUser -SamAccountName ('%U%' -split '\s*,\s*') -HomeFolder %H% %X%"
%PS% "%MOD% %CMD% -WhatIf"
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% %CMD% -Confirm:$false | Format-Table Login, Message, Home, Backup -AutoSize -Wrap"
goto end
:restore
%PS% "%MOD% Get-DUDeletedUser | Format-Table Login, Name, Geloescht, OU -AutoSize"
set "U="
set /p U=Anmeldename zum Wiederherstellen: 
if "%U%"=="" goto end
%PS% "%MOD% Restore-DUDeletedUser -SamAccountName '%U%' -Confirm:$false"
goto end
:bin
%PS% "%MOD% Enable-DUAdRecycleBin -WhatIf"
set "OK=N"
set /p OK=AD-Papierkorb aktivieren (nicht rueckgaengig)? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% Enable-DUAdRecycleBin -Confirm:$false"
:end
pause
