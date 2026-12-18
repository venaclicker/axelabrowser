@echo off
setlocal EnableExtensions
cd /d "%~dp0"

if not exist ".venv\Scripts\pyinstaller.exe" (
    echo PyInstaller not found in .venv.
    echo Run: .venv\Scripts\pip install pyinstaller
    pause
    exit /b 1
)

echo === Building Axela.exe ===
".venv\Scripts\pyinstaller.exe" --noconfirm --distpath dist --workpath build Axela.spec
if errorlevel 1 (
    echo.
    echo Build FAILED.
    pause
    exit /b 1
)

echo.
echo Done. Result: %~dp0dist\Axela.exe
pause
