@echo off
setlocal
cd /d "%~dp0"
python --version
if errorlevel 1 (
  echo Python 3.10 or newer is required.
  pause
  exit /b 1
)
python -m pip install --upgrade pip
if errorlevel 1 exit /b 1
python -m pip install -r requirements.txt
if errorlevel 1 exit /b 1
python -m PyInstaller --noconfirm --clean --onefile --windowed --name ProxyHunter app.py
if errorlevel 1 exit /b 1
echo.
echo Build complete: %CD%\dist\ProxyHunter.exe
pause
