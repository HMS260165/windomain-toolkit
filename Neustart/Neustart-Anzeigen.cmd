@echo off
rem DomainUpdate - geplante Neustarts anzeigen oder abbrechen.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PCS="
set /p PCS=Computer (Enter = dieser Computer): 
if "%PCS%"=="" set "PCS=%COMPUTERNAME%"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Get-DURebootSchedule -ComputerName ('%PCS%' -split '\s*,\s*') | Format-List ComputerName,State,Planned,OnlyIfRequired,RebootPending,LastBoot,LoggedOnUser,LastLog"
set "ABORT="
set /p ABORT=Geplante Neustarts abbrechen? (j/N): 
if /i "%ABORT%"=="j" powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1'; Clear-DURebootSchedule -ComputerName ('%PCS%' -split '\s*,\s*') -Confirm:$false | Format-Table -AutoSize"
pause
