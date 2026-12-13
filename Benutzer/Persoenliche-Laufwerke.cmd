@echo off
rem DomainUpdate - Freigabe fuer persoenliche Laufwerke (Home$) bzw. Ordnerumleitung (Umleitung$) einrichten
rem (NTFS-Rechte nach Microsoft-Empfehlung, zugriffsbasierte Aufzaehlung) und Basisordner fuer einen Benutzer anlegen.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo F = Freigabe fuer persoenliche Laufwerke einrichten (Server, Ordner, Home$)
echo B = Basisordner fuer einen Benutzer anlegen und eintragen
echo U = Ordnerumleitung vorbereiten (Freigabe Umleitung$, GPO, Anleitung, Editor)
echo A = vorhandene Ordnerumleitungen anzeigen
set "MODE=F"
set /p MODE=Auswahl [F]: 
set "CMD="
if /i "%MODE%"=="A" %PS% "%MOD% Get-DUFolderRedirection | Format-Table Folder, Group, Target, GpoName -AutoSize"
if /i "%MODE%"=="F" goto share
if /i "%MODE%"=="B" goto home
if /i "%MODE%"=="U" goto redirect
goto end
:share
set "SRV=%COMPUTERNAME%"
set /p SRV=Server [%COMPUTERNAME%]: 
set "LP=D:\Home"
set /p LP=Lokaler Ordner auf dem Server [D:\Home]: 
set "SN=Home$"
set /p SN=Freigabename [Home$]: 
set "CMD=New-DUUserShare -ComputerName '%SRV%' -LocalPath '%LP%' -ShareName '%SN%'"
goto run
:home
set "U="
set /p U=Anmeldename: 
set "R="
set /p R=Stammpfad (z.B. \\SERVER01\Home$): 
set "D=H:"
set /p D=Laufwerk [H:]: 
if "%U%"=="" goto end
set "CMD=New-DUHomeFolder -SamAccountName '%U%' -Path '%R%\%U%' -Drive '%D%'"
goto run
:redirect
set "SRV=%COMPUTERNAME%"
set /p SRV=Server [%COMPUTERNAME%]: 
set "LP=D:\Umleitung"
set /p LP=Lokaler Ordner auf dem Server [D:\Umleitung]: 
set "OU="
set /p OU=GPO verknuepfen mit (OU der Benutzer, DN): 
if "%OU%"=="" goto end
set "CMD=New-DUFolderRedirection -ComputerName '%SRV%' -LocalPath '%LP%' -LinkTo '%OU%'"
:run
%PS% "%MOD% %CMD% -WhatIf"
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% %CMD% -Confirm:$false | Format-List"
:end
pause
