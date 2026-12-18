@echo off
setlocal EnableExtensions

rem Always run from the folder containing this file.
cd /d "%~dp0"
if errorlevel 1 (
    echo Failed to open the application folder.
    pause
    exit /b 1
)

set "PYTHON="
if exist "%~dp0.venv\Scripts\python.exe" set "PYTHON=%~dp0.venv\Scripts\python.exe"
if not defined PYTHON (
    where py.exe >nul 2>&1
    if not errorlevel 1 set "PYTHON=py.exe"
)
if not defined PYTHON (
    where python.exe >nul 2>&1
    if not errorlevel 1 set "PYTHON=python.exe"
)

if not defined PYTHON (
    echo Python was not found.
    echo Install Python 3.10 or newer, or create .venv in this folder.
    pause
    exit /b 1
)

if not exist "%~dp0main.py" (
    echo main.py was not found in:
    echo %~dp0
    pause
    exit /b 1
)

"%PYTHON%" "%~dp0main.py"
set "EXIT_CODE=%errorlevel%"

if not "%EXIT_CODE%"=="0" (
    echo.
    echo Browser exited with error code %EXIT_CODE%.
    pause
)

exit /b %EXIT_CODE%
