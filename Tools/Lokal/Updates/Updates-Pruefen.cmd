@echo off
rem Lokal-Update-Tool - nur pruefen, welche Updates fehlen (Windows Update + winget). Aendert nichts.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "DRV=N"
set /p DRV=Auch Treiber aus Windows Update pruefen? J/N [N]: 
set "X="
if /i "%DRV%"=="J" set "X=-IncludeDrivers"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\Start-DomainUpdate.ps1" -Local -ScanOnly %X%
pause
