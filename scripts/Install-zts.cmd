@echo off
rem Double-click this to install zts. It runs install-windows-ui.ps1 next to it, which asks for administrator rights once.
title Install zts
if not exist "%~dp0install-windows-ui.ps1" (
  echo Extract the whole zip first: right-click it, choose Extract All, and open Install-zts.cmd in the new folder.
  pause
  exit /b 1
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0install-windows-ui.ps1"
set result=%errorlevel%
pause
exit /b %result%
