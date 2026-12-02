@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0netdiag.ps1" %*
exit /b %ERRORLEVEL%
