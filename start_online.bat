@echo off
REM ============================================================================
REM KHOI DONG HE THONG ONLINE HTTPS (BACKEND + FRONTEND PROXY + CLOUDFLARE TUNNEL)
REM Cho phep nhieu nguoi dung tren nhieu thiet bi truy cap Online qua HTTPS!
REM ============================================================================
title SecOps Platform - Online HTTPS Launcher

set "PROJECT_ROOT=%~dp0"
set "PYTHON_BIN=%PROJECT_ROOT%backend\venv\Scripts\python.exe"
if not exist "%PYTHON_BIN%" (
    set "PYTHON_BIN=python"
)

echo ============================================================================
echo   SECOPS ACTIVE DEFENSE PLATFORM - TRIEN KHAI ONLINE HTTPS (DA NGUOI DUNG)
echo ============================================================================
echo [1/3] Khoi dong FastAPI Backend (MySQL 8.0 - 22 bang) tai cong 8000...
netstat -ano | findstr ":8000 " | findstr "LISTENING" >nul
if %errorLevel% neq 0 (
    start "SecOps FastAPI Backend - Port 8000" cmd /k "cd /d "%PROJECT_ROOT%backend" && "%PYTHON_BIN%" -m uvicorn main:app --host 0.0.0.0 --port 8000"
    timeout /t 3 /nobreak >nul
) else (
    echo     - [OK] Backend da dang chay tai cong 8000.
)

echo [2/3] Khoi dong React Frontend + Proxy /api tai cong 3000...
netstat -ano | findstr ":3000 " | findstr "LISTENING" >nul
if %errorLevel% neq 0 (
    start "SecOps React Frontend - Port 3000" cmd /k "cd /d "%PROJECT_ROOT%frontend" && npm run build && npm run preview -- --host 0.0.0.0 --port 3000"
    timeout /t 5 /nobreak >nul
) else (
    echo     - [OK] Frontend da dang chay tai cong 3000.
)

echo [3/3] Mo duong ham HTTPS Online (Cloudflare Tunnel) tro toi http://localhost:3000 ...
echo       Luu y: Chia se duong link https://*.trycloudflare.com ben duoi cho nhieu
echo       nguoi dung cung truy cap (Trang SOC: /  |  Cong Khach hang: /client).
echo ============================================================================

set "CF_BIN=C:\Program Files (x86)\cloudflared\cloudflared.exe"
if exist "%CF_BIN%" (
    "%CF_BIN%" tunnel --url http://localhost:3000 --http-host-header="localhost:3000"
) else (
    cloudflared tunnel --url http://localhost:3000 --http-host-header="localhost:3000"
)
pause
