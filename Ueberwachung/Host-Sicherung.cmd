@echo off
rem WinDomain Toolkit - AUF DEM HYPER-V-HOST starten: meldet den Stand der Datensicherung stuendlich an die virtuellen Server dieses Hosts.
rem Noetig nur, wenn der Host nicht in der Domaene ist. Aendert an der Sicherung nichts, braucht kein Kennwort und keine Freigabe.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
echo E = einrichten und sofort melden (stuendliche Aufgabe WinDomainToolkit-HostSicherung)
echo A = nur anzeigen, was gemeldet wuerde
echo X = wieder entfernen
set "MODE=E"
set /p MODE=Auswahl [E]: 
set "ACT=Install"
if /i "%MODE%"=="A" set "ACT=Show"
if /i "%MODE%"=="X" set "ACT=Remove"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Host-Sicherung.ps1" -Action %ACT%
pause
