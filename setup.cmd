@echo off
rem Double-click friendly wrapper: runs setup.ps1 without changing your PowerShell execution policy.
rem   setup.cmd              install / update
rem   setup.cmd -Uninstall   remove
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1" %*
set RC=%ERRORLEVEL%
if "%~1"=="" pause
exit /b %RC%
