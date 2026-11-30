@echo off
setlocal
cd /d "%~dp0"
title Blotter setup
echo.
echo  Blotter setup
echo  -------------
echo  Blotter brings its own Python, so nothing gets installed. This checks that
echo  it can run here, fetches the rules and offers the optional extras.
echo.

if /i not "%PROCESSOR_ARCHITECTURE%"=="ARM64" if /i not "%PROCESSOR_ARCHITEW6432%"=="ARM64" goto not_arm
echo  This PC has an ARM processor (Windows on ARM, such as a Snapdragon laptop).
echo  Blotter doesn't work on those: it needs an Intel or AMD processor.
echo  Setup stopped here and nothing on this PC was changed.
echo.
pause
exit /b 1
:not_arm

rem --- 0. A good place for the Blotter folder ---------------------------
rem Two common traps: Windows' "Extract All" makes a blotter-X.Y.Z folder inside a blotter-X.Y.Z folder, and a
rem Desktop or Documents folder backed up by OneDrive syncs the thousands of files in python. Offer a copy in
rem %USERPROFILE%\Blotter (never synced) and continue setup there; the old folder can be deleted afterwards.
set "HERE=%~dp0"
set "HERE=%HERE:~0,-1%"
set "TARGET=%USERPROFILE%\Blotter"
if /i "%HERE%"=="%TARGET%" goto place_ok
set "WHY="
if /i not "%HERE:OneDrive=%"=="%HERE%" set "WHY=onedrive"
for %%A in ("%HERE%") do set "SELF=%%~nxA"
for %%A in ("%HERE%\..") do for %%B in ("%%~fA") do set "PARENT=%%~nxB"
if not defined WHY if /i "%SELF:~0,8%"=="blotter-" if /i "%PARENT:~0,8%"=="blotter-" set "WHY=double"
if not defined WHY goto place_ok
if "%WHY%"=="onedrive" goto place_onedrive
echo  This Blotter folder sits inside another Blotter folder, which Windows'
echo  "Extract All" does. It works, but it is easy to lose track of.
goto place_offer
:place_onedrive
echo  This Blotter folder is inside OneDrive, which would copy its thousands of
echo  files to the internet and can later hide them from Blotter.
:place_offer
echo  A better place is "%TARGET%".
if exist "%TARGET%" goto place_taken
choice /c YN /m " Copy Blotter there and continue setup from there"
if errorlevel 2 goto place_stay
robocopy "%HERE%" "%TARGET%" /E /XD .venv .git /R:2 /W:2 /NFL /NDL /NJH /NJS /NP >nul
if errorlevel 8 goto place_failed
echo.
echo  Copied. Setup continues in a new window, from "%TARGET%".
echo  When it has finished, you can delete this folder: "%HERE%"
echo  From now on, Blotter is in "%TARGET%".
echo.
start "Blotter setup" "%TARGET%\setup.bat"
pause
exit /b 0
:place_taken
echo  There is already a folder there. If it is Blotter, close this window and
echo  double-click setup.bat in %TARGET% instead.
choice /c YN /m " Set up Blotter here anyway"
if errorlevel 2 goto place_quit
goto place_ok
:place_quit
echo.
pause
exit /b 1
:place_failed
echo  Copying didn't work, so setup continues here.
goto place_ok
:place_stay
echo  OK, setting up here.
:place_ok
echo.

rem --- 1. Blotter's own Python ----------------------------------------------
set "PY=python\python.exe"
if not exist "%PY%" set "PY=.venv\Scripts\python.exe"
if exist "%PY%" goto have_python
echo  This Blotter folder has no Python in it. Unpack the release zip again and
echo  use the folder with setup.bat in it. In a Git copy, see README.txt,
echo  FOR DEVELOPERS.
goto failed

:have_python
rem Blotter itself must load. The parts single checks need (YARA, 7z, signatures) only get a warning below:
rem Smart App Control sometimes blocks one for a while, and those checks then fail closed (blotter
ative.py).
"%PY%" -c "import blotter.app, blotter.checks" >nul 2>&1
if not errorlevel 1 goto python_ok
echo  Windows or an antivirus stopped part of Blotter from loading.
echo  Don't unblock anything or change any setting. Take a screenshot of this
echo  window and of any warning, and send it to the person who gave you Blotter.
goto failed
:python_ok
"%PY%" -c "import blotter.native as n; n.warn()"

rem --- 2. Rules: YARA Forge, capa and the signed intel pack (a few MB, checked) ---
echo.
echo  Downloading the rules Blotter uses (YARA Forge, capa, intel pack) ...
"%PY%" -m blotter.updates

rem --- 3. API keys (optional) ----------------------------------------------
echo.
echo  VirusTotal and MalwareBazaar keys are optional. Blotter works without them;
echo  only those two answers are missing. They are free; README.txt says where to get them.
choice /c YS /m " Add keys now (Y) or skip (S)"
if errorlevel 2 goto keys_done
"%PY%" -m blotter.keysetup
:keys_done

rem --- 4. Desktop shortcut (optional; it only opens Blotter when double-clicked) ---
echo.
choice /c YN /m " Put a Blotter shortcut on your desktop"
if errorlevel 2 goto shortcut_done
"%PY%" -m blotter.shortcut
:shortcut_done

rem --- 5. The check code of Blotter's signing keys ------------------------
echo.
echo  If the person who gave you Blotter sent you a check code, compare it with
echo  this one. All 12 characters must be the same; if not, stop and ask them.
"%PY%" -m blotter.signing

echo.
echo  Setup finished. Double-click the Blotter shortcut (or "Start Blotter.bat")
echo  to use Blotter.
echo  To get a newer version later, double-click update.bat.
echo.
pause
exit /b 0

:failed
echo.
echo  Setup didn't finish. The lines above say what went wrong.
echo.
pause
exit /b 1
