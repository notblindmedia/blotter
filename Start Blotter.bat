@echo off
cd /d "%~dp0"
title Blotter
set "PY=python\python.exe"
if not exist "%PY%" set "PY=.venv\Scripts\python.exe"
if exist ".update-new\python-ready" (
    echo An update isn't finished yet. Double-click update.bat first.
    pause
    exit /b 1
)
if not exist "%PY%" (
    echo This Blotter folder has no Python in it. Unpack the release zip again.
    pause
    exit /b 1
)
"%PY%" -m blotter %*
if errorlevel 1 pause
