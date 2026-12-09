@echo off
cd /d "%~dp0"
if not exist .venv (
  echo First run: setting up Python environment...
  py -m venv .venv || python -m venv .venv
  .venv\Scripts\python.exe -m pip install -q -r requirements.txt
)
start "" http://127.0.0.1:8080
.venv\Scripts\python.exe app.py %*
pause
