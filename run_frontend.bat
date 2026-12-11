@echo off
setlocal
cd /d "%~dp0frontend"
if errorlevel 1 exit /b 1
if not exist node_modules (
  npm install
  if errorlevel 1 exit /b 1
)
npm run dev -- --host 127.0.0.1 --port 5173 --strictPort
exit /b %errorlevel%
