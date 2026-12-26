@echo off
rem Double-click to start the ACME Email S/MIME interface.
rem Run "launch-gui.bat -ChooseFolder" to pick the certificate folder again, or
rem "launch-gui.bat -Uninstall" to remove it (your certificates are kept).
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0launch-gui.ps1" %*
if errorlevel 1 pause
