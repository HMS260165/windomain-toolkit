@echo off
rem WinDomain Toolkit - Anmeldedaten, mit denen DHCP-Server Namen im DNS eintragen, pruefen und durch ein eigenes einfaches Konto ersetzen
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
echo Steht im DHCP-Server ein Konto mit altem Kennwort, z. B. administrator, zaehlt Windows laufend Fehlanmeldungen und sperrt das Konto.
echo.
echo P = pruefen (alle Server aus dem AD, nur lesen)
echo U = umstellen: eigenes einfaches Konto svc-dhcp-dns einrichten und eintragen
echo R = Umstellung zuruecknehmen
echo H = dieser Computer ist der DHCP-Server: gefuehrt pruefen und umstellen
set "MODE=P"
set /p MODE=Auswahl [P]: 
if /i "%MODE%"=="P" %PS% "%MOD% Get-DUDhcpDnsCheck | Format-List Computer, Ampel, Pruefung, Details, Empfehlung"
if /i "%MODE%"=="U" goto umstellen
if /i "%MODE%"=="R" goto zurueck
if /i "%MODE%"=="H" powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\DomainUpdate\Private\DhcpDnsKonto.ps1"
goto end
:umstellen
set "PC="
set /p PC=Name des DHCP-Servers: 
if "%PC%"=="" goto end
echo.
echo Neues Konto svc-dhcp-dns, nur Domaenen-Benutzer. Das Kennwort wird ausgewuerfelt, nie angezeigt und nirgends gespeichert.
echo Das bisher eingetragene Kennwort laesst sich nicht auslesen: Der Rueckweg entfernt die Anmeldedaten ganz.
set "J=N"
set /p J=Auf %PC% jetzt umstellen? J/N [N]: 
if /i "%J%"=="J" %PS% "%MOD% (Set-DUDhcpDnsAccount -ComputerName '%PC%' -Confirm:$false).Ergebnis"
goto end
:zurueck
set "PC="
set /p PC=Name des DHCP-Servers: 
if "%PC%"=="" goto end
echo Entfernt die Anmeldedaten im DHCP-Server, die Rechte und das Konto svc-dhcp-dns.
set "J=N"
set /p J=Auf %PC% jetzt zuruecknehmen? J/N [N]: 
if /i "%J%"=="J" %PS% "%MOD% (Set-DUDhcpDnsAccount -ComputerName '%PC%' -Undo -Confirm:$false).Ergebnis"
:end
pause
