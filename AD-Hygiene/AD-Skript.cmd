@echo off
rem DomainUpdate - AD-Skript: fertiges PowerShell-Skript zu einem Pruefpunkt ohne automatische Korrektur (z. B. Schattenkopien).
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "PS=powershell.exe -NoProfile -ExecutionPolicy Bypass -Command"
set "MOD=Import-Module '%~dp0..\DomainUpdate\DomainUpdate.psd1';"
%PS% "%MOD% Get-DUAdHealth -Cached | Where-Object Skript | Format-Table Id, Ampel, Pruefung, Wert -AutoSize"
set "ID="
set /p ID=Pruefpunkt (Id, z. B. B3): 
if "%ID%"=="" goto end
%PS% "%MOD% $c = Import-DUConfig; $d = Join-Path (Split-Path $c.Reporting.OutputPath) 'Skripte'; New-Item -ItemType Directory -Path $d -Force | Out-Null; $f = Join-Path $d ('AD-Hygiene_%ID%_' + (Get-Date -Format yyyyMMdd_HHmm) + '.ps1'); [IO.File]::WriteAllText($f, (Get-DUAdHealthScript -Id '%ID%'), (New-Object Text.UTF8Encoding($true))); 'Gespeichert: ' + $f; & notepad.exe $f"
echo.
echo Skript im Editor pruefen und anpassen. Ausfuehren: Rechtsklick - Mit PowerShell ausfuehren (als Admin)
echo oder: powershell -ExecutionPolicy Bypass -File "Pfad\zum\Skript.ps1"
:end
pause
