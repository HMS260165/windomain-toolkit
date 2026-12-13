@echo off
rem DomainUpdate - Druckerverwaltung: Drucker der Druckserver anzeigen, anlegen, freigeben, entfernen, Treiber installieren,
rem Zuweisung per Gruppenrichtlinie, Bericht. Aenderungen: Vorschau, Rueckfrage, vorher Sicherung.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo A = Drucker anzeigen
echo N = Drucker anlegen (IP, Treiber, Freigabe, im AD veroeffentlichen)
echo T = Druckertreiber installieren (Druckserver oder Clients)
echo Z = Drucker per GPO zuweisen
echo L = Zuweisungen anzeigen (Bestand aus allen GPOs, Bereitgestellte Drucker, Anmeldeskripte)
echo M = bestehende Zuweisung aendern (in derselben GPO)
echo X = Zuweisung aus GPO entfernen
echo E = Drucker entfernen
echo R = Druckerbericht (HTML/PDF/CSV)
set "MODE=A"
set /p MODE=Auswahl [A]: 
set "CMD="
if /i "%MODE%"=="A" %PS% "%MOD% Get-DUPrinter | Format-Table Server, Name, Unc, Published, Driver, IP, Location, Status -AutoSize"
if /i "%MODE%"=="L" %PS% "%MOD% Get-DUPrinterMap | Sort-Object Path | Format-Table Path, Default, GroupText, SystemsText, Kind, Part, Source -AutoSize -Wrap"
if /i "%MODE%"=="R" %PS% "%MOD% Export-DUPrinterReport -Format Html,Pdf,Csv -Open | Select-Object FullName"
if /i "%MODE%"=="N" goto new
if /i "%MODE%"=="T" goto driver
if /i "%MODE%"=="Z" goto map
if /i "%MODE%"=="E" goto remove
if /i "%MODE%"=="M" goto change
if /i "%MODE%"=="X" goto unmap
goto end
:new
set "SRV=%COMPUTERNAME%"
set /p SRV=Druckserver [%COMPUTERNAME%]: 
set "N="
set /p N=Name des Druckers: 
set "IP="
set /p IP=IP-Adresse: 
%PS% "%MOD% (Get-DUPrinterInventory -ComputerName '%SRV%').Drivers | Format-Table Name, Type, PackageAware -AutoSize"
set "DRV="
set /p DRV=Treiber (genauer Name aus der Liste): 
set "SH="
set /p SH=Freigabename (leer = nicht freigeben): 
set "LOC="
set /p LOC=Standort (optional): 
if "%N%"=="" goto end
set "CMD=Add-DUPrinter -ComputerName '%SRV%' -Name '%N%' -Driver '%DRV%' -IP '%IP%' -ShareName '%SH%' -Location '%LOC%' -Publish"
goto run
:driver
set "INF="
set /p INF=Ordner mit dem entpackten Treiber (.inf): 
set "DRV="
set /p DRV=Genauer Treibername: 
set "PCS="
set /p PCS=Rechner (mehrere mit Komma): 
if "%PCS%"=="" goto end
set "CMD=Install-DUPrinterDriver -ComputerName ('%PCS%' -split '\s*,\s*') -InfFolder '%INF%' -DriverName '%DRV%'"
goto run
:map
set "P="
set /p P=Drucker (\\Server\Freigabe): 
set "GRP="
set /p GRP=Nur fuer Gruppe(n), mehrere mit Komma (leer = alle Benutzer): 
set "DEF=N"
set /p DEF=Als Standarddrucker? J/N [N]: 
if "%P%"=="" goto end
set "DF="
if /i "%DEF%"=="J" set "DF=-Default"
set "CMD=$g = @('%GRP%' -split '\s*,\s*' | Where-Object { $_ }); $gp = Get-DUMapGpoSuggestion -Maps @(Get-DUPrinterMap -NoScripts -NoDeployed) -Default 'DomainUpdate - Drucker'; New-DUPrinterMap -Path '%P%' -Group $g %DF% -GpoName $gp"
echo Die Zuweisung kommt in die GPO, die bereits Druckerzuweisungen enthaelt (sonst 'DomainUpdate - Drucker').
goto run
:change
%PS% "%MOD% Get-DUPrinterMap -NoScripts -NoDeployed | Format-Table Path, Default, GroupText, SystemsText, Part, GpoName, Uid -AutoSize"
set "GPO="
set /p GPO=GPO-Name: 
set "UID="
set /p UID=Uid der Zuweisung: 
if "%UID%"=="" goto end
set "PRT=User"
set "PT="
set /p PT=Teil: B = Benutzer, C = Computer [B]: 
if /i "%PT%"=="C" set "PRT=Machine"
set "ARGS="
set "P="
set /p P=Neuer Drucker \\Server\Freigabe (leer = unveraendert): 
if not "%P%"=="" set "ARGS=%ARGS% -Path '%P%'"
set "DEF="
set /p DEF=Standarddrucker? J/N (leer = unveraendert): 
if /i "%DEF%"=="J" set "ARGS=%ARGS% -Default $true"
if /i "%DEF%"=="N" set "ARGS=%ARGS% -Default $false"
set "GRP="
set /p GRP=Gruppe(n) mit Komma (leer = unveraendert, - = alle Benutzer): 
if "%GRP%"=="-" set "ARGS=%ARGS% -Group @()"
if not "%GRP%"=="" if not "%GRP%"=="-" set "ARGS=%ARGS% -Group @('%GRP%' -split '\s*,\s*')"
set "SYS="
set /p SYS=Systeme: A = Arbeitsplaetze, S = Server, X = alle (leer = unveraendert): 
if /i "%SYS%"=="A" set "ARGS=%ARGS% -Systems Clients"
if /i "%SYS%"=="S" set "ARGS=%ARGS% -Systems Servers"
if /i "%SYS%"=="X" set "ARGS=%ARGS% -Systems All"
set "CMD=Set-DUPrinterMap -GpoName '%GPO%' -Uid '%UID%' -Part %PRT% %ARGS%"
goto run
:unmap
%PS% "%MOD% Get-DUPrinterMap -NoScripts -NoDeployed | Where-Object Part -eq 'Benutzer' | Format-Table Path, GroupText, GpoName, Uid -AutoSize"
set "GPO="
set /p GPO=GPO-Name: 
set "UID="
set /p UID=Uid der Zuweisung: 
if "%UID%"=="" goto end
set "CMD=Remove-DUPrinterMap -GpoName '%GPO%' -Uid '%UID%'"
goto run
:remove
set "SRV=%COMPUTERNAME%"
set /p SRV=Druckserver [%COMPUTERNAME%]: 
set "N="
set /p N=Name des Druckers: 
if "%N%"=="" goto end
set "CMD=Remove-DUPrinter -ComputerName '%SRV%' -Name '%N%'"
:run
%PS% "%MOD% %CMD% -WhatIf"
set "OK=N"
set /p OK=So ausfuehren? J/N [N]: 
if /i "%OK%"=="J" %PS% "%MOD% %CMD% -Confirm:$false | Format-List"
:end
pause
