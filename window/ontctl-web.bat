@echo off
chcp 65001 >nul
title DAFFIYANER ONT Controller - Windows
cd /d "%~dp0\.."
echo.
echo  =============================================
echo   DAFFIYANER ONT Controller  -  perangkat sendiri
echo  =============================================
echo.
where python >nul 2>nul
if errorlevel 1 (
  echo  [!] Python tidak ditemukan. Install dulu dari https://www.python.org/downloads/
  echo      (centang "Add Python to PATH" saat install)
  pause
  exit /b 1
)
echo  [1/2] Menyalakan server di http://127.0.0.1:8080
start "" http://127.0.0.1:8080
python ont-web.py --host 127.0.0.1 --port 8080
echo.
echo  Server berhenti. Tutup jendela ini.
pause
