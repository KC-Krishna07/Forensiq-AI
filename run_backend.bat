@echo off
setlocal
cd /d "%~dp0backend"
if not exist .venv\Scripts\python.exe (
  py -3.12 -m venv .venv
  if errorlevel 1 (
    echo Python 3.12 is required. Install it and ensure the Windows py launcher can find it.
    exit /b 1
  )
)
.\.venv\Scripts\python.exe -c "import sys; raise SystemExit(0 if sys.version_info[:2] == (3, 12) else 1)"
if errorlevel 1 (
  echo The existing backend .venv is not Python 3.12. Recreate it with: py -3.12 -m venv .venv
  exit /b 1
)
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
if errorlevel 1 exit /b 1
set PYTHONPATH=.
.\.venv\Scripts\python.exe -m uvicorn forensiq.main:app --reload --host 127.0.0.1 --port 8000
