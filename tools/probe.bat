@echo off
rem probe.bat — Windows baslatıcı (probe.ps1)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0probe.ps1" %*
