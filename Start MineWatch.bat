@echo off
setlocal
cd /d "%~dp0"

set "PY_CMD="
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)" >nul 2>&1
    if not errorlevel 1 set "PY_CMD=.venv\Scripts\python.exe"
)

if not defined PY_CMD (
    where py >nul 2>&1
    if not errorlevel 1 (
        py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)" >nul 2>&1
        if not errorlevel 1 set "PY_CMD=py -3"
    )
)

if not defined PY_CMD (
    where python >nul 2>&1
    if not errorlevel 1 (
        python -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)" >nul 2>&1
        if not errorlevel 1 set "PY_CMD=python"
    )
)

if not defined PY_CMD (
    echo.
    echo [MineWatch Error] Python 3.10 or newer was not found.
    echo [How to Fix]      Download Python 3.10+ from https://www.python.org/downloads/
    echo                   Check "Add Python to PATH" during installation, then double-click this file again.
    echo.
    pause
    exit /b 1
)

%PY_CMD% "%~dp0run.py" %*
if errorlevel 1 (
    echo.
    echo MineWatch exited with an error. See the message above.
    pause
    exit /b 1
)
