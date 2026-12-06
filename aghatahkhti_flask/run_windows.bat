@echo off
setlocal EnableExtensions
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
  echo [1/3] Finding a supported Python version...
  if exist ".venv" rmdir /s /q ".venv"
  call :create_venv
  if errorlevel 1 goto :venv_error
)

".venv\Scripts\python.exe" -c "import sys; raise SystemExit(0 if sys.version_info >= (3,11) else 1)"
if errorlevel 1 (
  echo The existing .venv uses Python older than 3.11.
  echo Close this window, delete the .venv folder, then run this file again.
  pause
  exit /b 1
)

echo [2/3] Installing required packages...
".venv\Scripts\python.exe" -m pip install --upgrade pip
if errorlevel 1 (
  echo Could not upgrade pip. Check your internet connection.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -m pip install --only-binary=Pillow -r requirements.txt
if errorlevel 1 (
  echo Dependency installation failed.
  echo This version requires internet access and a Python 3.11+ 64-bit installation.
  pause
  exit /b 1
)

if not exist ".env" (
  copy ".env.example" ".env" >nul
  echo Created .env from .env.example. Configure admin and site settings before production.
)
".venv\Scripts\python.exe" init_local.py
if errorlevel 1 (
  echo Local initialization failed.
  pause
  exit /b 1
)

echo [3/3] Opening browser and starting the local website...
start "" cmd /c "timeout /t 3 /nobreak >nul & start http://127.0.0.1:5000"
".venv\Scripts\python.exe" app.py
pause
goto :eof

:create_venv
py -3.15 --version >nul 2>&1
if not errorlevel 1 (
  py -3.15 -m venv .venv
  if errorlevel 1 exit /b 1
  exit /b 0
)
py -3.14 --version >nul 2>&1
if not errorlevel 1 (
  py -3.14 -m venv .venv
  if errorlevel 1 exit /b 1
  exit /b 0
)
py -3.13 --version >nul 2>&1
if not errorlevel 1 (
  py -3.13 -m venv .venv
  if errorlevel 1 exit /b 1
  exit /b 0
)
py -3.12 --version >nul 2>&1
if not errorlevel 1 (
  py -3.12 -m venv .venv
  if errorlevel 1 exit /b 1
  exit /b 0
)
py -3.11 --version >nul 2>&1
if not errorlevel 1 (
  py -3.11 -m venv .venv
  if errorlevel 1 exit /b 1
  exit /b 0
)
echo Python 3.11 or newer was not found.
echo Install Python 3.11-3.15 from python.org and enable the Python Launcher.
exit /b 1

:venv_error
echo Could not create the virtual environment.
echo Check that Python and the Windows Python Launcher are installed correctly.
pause
exit /b 1
