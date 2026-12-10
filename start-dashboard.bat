@echo off
setlocal EnableExtensions
title ZeroPulse - Dashboard Server

set "ROOT_DIR=%~dp0"
set "BACKEND_DIR=%ROOT_DIR%backend"
set "PYTHON_EXE=%BACKEND_DIR%\.venv\Scripts\python.exe"
set "PYTHONW_EXE=%BACKEND_DIR%\.venv\Scripts\pythonw.exe"
set "APP_URL=http://127.0.0.1:8000"
set "HEALTH_URL=http://127.0.0.1:8000/api/health"

cd /d "%BACKEND_DIR%" 2>nul
if errorlevel 1 (
    echo [ERROR] Backend directory not found: "%BACKEND_DIR%"
    pause
    exit /b 1
)

if not exist "%PYTHON_EXE%" (
    echo [ERROR] Virtual environment Python not found: "%PYTHON_EXE%"
    echo         Create it and install dependencies first:
    echo           cd /d "%BACKEND_DIR%"
    echo           python -m venv .venv
    echo           .venv\Scripts\python.exe -m pip install -r requirements.txt
    pause
    exit /b 1
)

if not exist "%BACKEND_DIR%\app\main.py" (
    echo [ERROR] Application entrypoint not found: "%BACKEND_DIR%\app\main.py"
    pause
    exit /b 1
)

if not exist "%ROOT_DIR%frontend\dist\index.html" (
    echo [WARN] Built frontend UI not found at "%ROOT_DIR%frontend\dist\index.html".
    echo        The API will start, but "/" will return 404 until you run:
    echo          cd /d "%ROOT_DIR%frontend" ^&^& npm run build
)

"%PYTHON_EXE%" -c "import json,socket,sys,urllib.request; exec('\nopen_np=urllib.request.build_opener(urllib.request.ProxyHandler({})).open\ntry:\n with open_np(sys.argv[1],timeout=1.5) as r:\n  d=json.loads(r.read().decode())\n  sys.exit(10 if r.status==200 and d.get(sys.argv[2])==sys.argv[3] else 20)\nexcept Exception: pass\ntry:\n with socket.create_connection((sys.argv[4],int(sys.argv[5])),timeout=0.4): sys.exit(20)\nexcept OSError: sys.exit(0)\n')" "%HEALTH_URL%" "status" "ok" "127.0.0.1" "8000"
set "PORT_STATE=%errorlevel%"

if "%PORT_STATE%"=="10" goto already_running
if "%PORT_STATE%"=="20" goto port_in_use

echo Starting ZeroPulse on %APP_URL% ...
echo Press Ctrl+C in this window to stop the server.

if /i "%~1"=="--no-browser" goto run_server
if defined ZEROPULSE_NO_BROWSER goto run_server
if defined VULNTRACKER_NO_BROWSER goto run_server

set "WAITER_EXE=%PYTHON_EXE%"
set "START_FLAGS=/b"
if exist "%PYTHONW_EXE%" set "WAITER_EXE=%PYTHONW_EXE%"
if exist "%PYTHONW_EXE%" set "START_FLAGS="
start "" %START_FLAGS% "%WAITER_EXE%" -c "import sys,time,urllib.request,webbrowser; exec('\nopen_np=urllib.request.build_opener(urllib.request.ProxyHandler({})).open\nfor _ in range(80):\n try:\n  with open_np(sys.argv[1],timeout=1) as r:\n   if r.status==200:\n    webbrowser.open(sys.argv[2]); break\n except Exception: pass\n time.sleep(0.25)\n')" "%HEALTH_URL%" "%APP_URL%"

:run_server
"%PYTHON_EXE%" -m uvicorn app.main:app --host 127.0.0.1 --port 8000
set "SERVER_EXIT=%errorlevel%"

if not "%SERVER_EXIT%"=="0" (
    echo.
    echo [ERROR] ZeroPulse server exited with code %SERVER_EXIT%.
) else (
    echo.
    echo ZeroPulse server stopped.
)
pause
exit /b %SERVER_EXIT%

:already_running
echo ZeroPulse is already running on %APP_URL%
if /i not "%~1"=="--no-browser" if not defined ZEROPULSE_NO_BROWSER if not defined VULNTRACKER_NO_BROWSER start "" "%APP_URL%"
ping -n 3 127.0.0.1 >nul
exit /b 0

:port_in_use
echo [ERROR] Port 8000 is already in use by another process on 127.0.0.1.
echo         Stop the other service on port 8000 and try again.
pause
exit /b 1
