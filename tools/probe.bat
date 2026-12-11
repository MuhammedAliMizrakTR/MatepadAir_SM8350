@echo off
rem probe.bat - Windows baslatici (probe.ps1)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0probe.ps1" %*
