@echo off
cd /d "%~dp0.."
set "PY=python\python.exe"
if not exist "%PY%" set "PY=.venv\Scripts\python.exe"
if not exist "%PY%" (
    echo This Blotter folder has no Python in it. Unpack the release zip again.
    pause
    exit /b 1
)
"%PY%" tools\make_test_files.py %*
pause
