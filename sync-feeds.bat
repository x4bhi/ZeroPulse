@echo off
setlocal EnableExtensions
title ZeroPulse - Live Feed Sync

set "ROOT_DIR=%~dp0"
set "BACKEND_DIR=%ROOT_DIR%backend"
set "PYTHON_EXE=%BACKEND_DIR%\.venv\Scripts\python.exe"
set "SYNC_CLI=%BACKEND_DIR%\sync_cli.py"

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

if not exist "%SYNC_CLI%" (
    echo [ERROR] Sync CLI script not found: "%SYNC_CLI%"
    pause
    exit /b 1
)

if not "%~1"=="" goto custom_args
echo Syncing live CVE feeds (CVEListV5, NVD, CISA KEV, FIRST EPSS, OSV, Exploits, Hydrate DB, Red Hat, Geo CNA)...
"%PYTHON_EXE%" "%SYNC_CLI%" --feeds cvelist_v5 nvd cisa_kev first_epss osv exploits hydrate_db redhat geo_cna --nvd-days 14 --nvd-max-pages 12 --cvelist-limit 500 --osv-limit 50
goto sync_done

:custom_args
echo Running sync_cli.py %*
"%PYTHON_EXE%" "%SYNC_CLI%" %*

:sync_done
set "SYNC_EXIT=%errorlevel%"
echo.
if not "%SYNC_EXIT%"=="0" (
    echo [ERROR] Feed sync failed with exit code %SYNC_EXIT%.
) else (
    echo [OK] Feed sync completed.
)
pause
exit /b %SYNC_EXIT%
