@echo off
setlocal
cd /d "%~dp0"
set "PY=..\.venv\Scripts\python.exe"
if not exist "%PY%" (
  echo [ERROR] venv not found: %PY%
  echo Create it from the workspace root:
  echo     python -m venv .venv
  echo     .venv\Scripts\python.exe -m pip install pynacl pyinstaller
  exit /b 1
)
"%PY%" -m PyInstaller --noconfirm --clean --onefile --noconsole ^
  --name OpenListCryptLocal ^
  --icon "assets\app.ico" ^
  --add-data "openlist_crypt\static;openlist_crypt\static" ^
  --add-data "assets\app.ico;assets" ^
  --collect-submodules nacl --collect-submodules cffi --hidden-import _cffi_backend ^
  --distpath dist --workpath build run_app.py
if errorlevel 1 (
  echo [ERROR] build failed
  exit /b 1
)
echo.
echo Build OK: dist\OpenListCryptLocal.exe
endlocal
