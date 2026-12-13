@echo off
rem DomainUpdate - Notfall-Einrichtung AM RECHNER: WinRM, Firewall, Netzwerkprofil, lokale Admins, optional Wake-on-LAN.
rem Fuer schwierige Faelle (nicht in der Domaene, anderes Subnetz, Profil Oeffentlich). Diese Datei und Rechner-Einrichten.ps1
rem zusammen auf den Rechner kopieren (z. B. USB-Stick) und per Doppelklick starten.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
echo.
echo  D = nur Diagnose (nichts aendern)
echo  E = einrichten
set "MODE=E"
set /p MODE=Auswahl [E]: 
if /i "%MODE%"=="D" goto diag
set "SRV="
set /p SRV=IP des Update-Servers und/oder Subnetz (z. B. 192.168.1.3 oder 192.168.1.0/24, mehrere mit Komma): 
set "PRIV=J"
set /p PRIV=Netzwerkprofil Oeffentlich auf Privat umstellen? J/N [J]: 
set "LAT=A"
set /p LAT=Lokale Administratoren remote zulassen? A = automatisch (nur ohne Domaene), J = ja, N = nein [A]: 
set "WOL=N"
set /p WOL=Wake-on-LAN einschalten (Netzwerkkarte, Schnellstart aus)? J/N [N]: 
set "OPT="
if /i "%PRIV%"=="N" set "OPT=%OPT% -NoPrivateProfile"
if /i "%WOL%"=="J" set "OPT=%OPT% -WakeOnLan"
set "LATV=Auto"
if /i "%LAT%"=="J" set "LATV=Ja"
if /i "%LAT%"=="N" set "LATV=Nein"
echo.
echo Einstellungen:
echo   Update-Server/Subnetz : %SRV%
echo   Profil auf Privat     : %PRIV%
echo   Lokale Admins remote  : %LATV%
echo   Wake-on-LAN           : %WOL%
echo.
set "OK=N"
set /p OK=So einrichten? J/N [N]: 
if /i not "%OK%"=="J" goto abbruch
if "%SRV%"=="" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Rechner-Einrichten.ps1" -LocalAdminRemote %LATV% %OPT%
) else (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& '%~dp0Rechner-Einrichten.ps1' -ServerIP ('%SRV%' -split '\s*,\s*') -LocalAdminRemote %LATV% %OPT%"
)
goto ende
:diag
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Rechner-Einrichten.ps1" -Diagnose
goto ende
:abbruch
echo Abgebrochen.
:ende
pause
