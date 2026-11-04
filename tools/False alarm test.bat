@echo off
cd /d "%~dp0.."
title Blotter false-alarm test
set "PY=python\python.exe"
if not exist "%PY%" set "PY=.venv\Scripts\python.exe"
if not exist "%PY%" (
    echo This Blotter folder has no Python in it. Unpack the release zip again.
    pause
    exit /b 1
)
set "FOLDER=%~1"
if "%FOLDER%"=="" set /p "FOLDER=Folder of trusted files to check: "
"%PY%" tools\false_alarm_test.py "%FOLDER%"
pause
