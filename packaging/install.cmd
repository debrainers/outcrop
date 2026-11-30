@echo off
set QUIET=
if /I "%~1"=="/Q" set QUIET=-Quiet
if /I "%~1"=="-Quiet" set QUIET=-Quiet
powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0install.ps1" %QUIET%
exit /b %ERRORLEVEL%
