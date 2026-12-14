@echo off
rem Lokal-Update-Tool - Oberflaeche fuer diesen Computer (Einzelplatz ohne Domaene). Fordert bei Bedarf Adminrechte an (UAC).
rem Startfehler stehen in GUI-Startfehler.log (im selben Ordner) und werden als Meldung angezeigt.
start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "try { & '%~dp0Show-DomainUpdateGui.ps1' -Local } catch { Add-Content -Path '%~dp0GUI-Startfehler.log' -Value ((Get-Date -Format s) + ' ' + ($_ | Out-String)) -Encoding UTF8; Add-Type -AssemblyName PresentationFramework; [void][System.Windows.MessageBox]::Show('Lokal-Update-Tool konnte nicht starten: ' + $_.Exception.Message + ' - Details in GUI-Startfehler.log', 'Lokal-Update-Tool', 'OK', 'Error') }"
