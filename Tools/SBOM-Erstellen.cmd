@echo off
rem SBOM (CycloneDX 1.6, CRA / BSI TR-03183-2) fuer dieses Paket erzeugen
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Build-SBOM.ps1" %*
pause
