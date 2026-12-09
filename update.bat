@echo off
setlocal
cd /d "%~dp0"
title Updating AP Provisioner

where git >nul 2>nul
if errorlevel 1 (
  echo Git is not installed. Download the latest ZIP from GitHub instead:
  echo   https://github.com/JWu-Online/aruba-ap-provisioner/archive/refs/heads/main.zip
  goto :end
)
if not exist .git (
  echo This folder was not cloned with git, so it can't update itself.
  echo Clone it once with:
  echo   git clone https://github.com/JWu-Online/aruba-ap-provisioner.git
  goto :end
)

echo Checking for updates...
for /f %%i in ('git rev-parse --short HEAD') do set OLD=%%i
git pull --ff-only
if errorlevel 1 (
  echo.
  echo Update FAILED. Usually this means files in this folder were edited by hand.
  echo To throw away local edits and take the GitHub version, run:
  echo   git fetch ^&^& git reset --hard origin/main
  echo Your AP progress and logs in the data folder are not affected by that.
  goto :end
)
for /f %%i in ('git rev-parse --short HEAD') do set NEW=%%i

if "%OLD%"=="%NEW%" (
  echo Already up to date ^(%NEW%^).
) else (
  echo.
  echo Updated %OLD% -^> %NEW%. Changes:
  git log --oneline %OLD%..%NEW%
)

if exist .venv (
  echo.
  echo Updating Python packages...
  .venv\Scripts\python.exe -m pip install -q -r requirements.txt
)

echo.
echo Done. If the provisioner is running, close its window and start run.bat again.
echo Your settings, AP progress and logs are kept.

:end
echo.
pause
