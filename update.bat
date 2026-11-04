@echo off
setlocal
cd /d "%~dp0"
title Blotter update
rem An earlier update stopped between moving the old Python out and the new one in: finish that first.
if not exist "python\python.exe" if exist ".update-new\python-ready" if exist ".update-new\python\python.exe" move ".update-new\python" "python" >nul 2>&1
set "PY=python\python.exe"
if not exist "%PY%" set "PY=.venv\Scripts\python.exe"
rem Everything runs as one block on purpose. Windows reads a .bat file bit by bit while running it, and an
rem update may replace this file; a block is read in full before it starts, so a new update.bat can't
rem confuse this run. No brackets in the echo lines below: they would end the block.
(
    echo.
    echo  Blotter update
    echo  --------------
    echo  Checks GitHub for a newer Blotter. It installs one only if the release key
    echo  signed it, it is newer than this one, and you say yes.
    echo.
    if not exist "%PY%" (
        echo  This Blotter folder has no Python in it. Unpack the release zip again.
        echo.
        pause
        exit /b 1
    )
    "%PY%" -m blotter.selfupdate
    rem Windows can't move the python folder while Python runs from it, so it goes in here, after Python has closed.
    rem Also after an earlier update that couldn't finish this step. Only a folder selfupdate marked as whole.
    if exist ".update-new\python-ready" if not exist ".update-new\python\python.exe" rmdir /s /q ".update-new"
    if exist ".update-new\python-ready" (
        if not exist ".update-old" mkdir ".update-old"
        if exist ".update-old\python" rmdir /s /q ".update-old\python"
        move "python" ".update-old\python" >nul 2>&1
        if exist "python\python.exe" (
            ping -n 6 127.0.0.1 >nul
            move "python" ".update-old\python" >nul 2>&1
        )
        if exist "python\python.exe" (
            echo  Blotter's Python folder is in use, so this update isn't finished.
            echo  Close Blotter and any window using that folder, then run update.bat again.
        ) else (
            move ".update-new\python" "python" >nul 2>&1
            if exist "python\python.exe" (
                rmdir /s /q ".update-new"
                echo  The new Python is in place. The update is finished.
            ) else (
                move ".update-old\python" "python" >nul 2>&1
                echo  The new Python couldn't be moved in, so this update isn't finished.
                echo  Close any window using the Blotter folder, then run update.bat again.
            )
        )
    )
    echo.
    pause
    exit /b
)
