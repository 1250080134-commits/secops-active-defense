@echo off
REM ============================================================================
REM KHOI DONG MAY PHONG THU (SOC DEFENDER SERVER) - CHAY CA BACKEND + FRONTEND
REM ============================================================================

net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [!] Vui long click chuot phai vao file start_defender_admin.bat va chon "Run as administrator"!
    pause
    exit /b 1
)

echo ============================================================================
echo   KHOI DONG HE THONG SOC DEFENDER (BACKEND 8000 + FRONTEND 3000)
echo ============================================================================

echo [1/4] Mo cong Windows Firewall cho phep May Tan Cong Ping va goi API 8000 / 3000...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Remove-NetFirewallRule -DisplayName 'SecOps_Allow_Port_8000','SecOps_Allow_ICMPv4' -ErrorAction SilentlyContinue; New-NetFirewallRule -DisplayName 'SecOps_Allow_Port_8000' -Direction Inbound -Protocol TCP -LocalPort 8000,3000,5173 -Action Allow -Profile Any | Out-Null; New-NetFirewallRule -DisplayName 'SecOps_Allow_ICMPv4' -Direction Inbound -Protocol ICMPv4 -IcmpType 8 -Action Allow -Profile Any | Out-Null"

echo [2/4] Dia chi IPv4 hien tai cua May Phong Thu:
powershell -NoProfile -Command "Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | Select-Object InterfaceAlias, IPAddress | Format-Table -AutoSize"

echo [3/4] Kiem tra Giao dien React Dashboard (http://localhost:3000)...
netstat -ano | findstr ":3000 " | findstr "LISTENING" >nul
if %errorLevel% neq 0 (
    echo     - Dang bat React Dashboard tai cong 3000 o cua so phu...
    start "React SOC Dashboard - Port 3000" cmd /k "cd /d "%~dp0frontend" && npm run dev -- --host 0.0.0.0 --port 3000"
) else (
    echo     - [OK] React Dashboard da dang chay san tai http://localhost:3000
)

echo [4/4] Dang khoi dong FastAPI Backend tai http://0.0.0.0:8000 ...
cd /d "%~dp0backend"
"C:\Users\admin\AppData\Local\Python\pythoncore-3.15-64\python.exe" -m uvicorn main:app --host 0.0.0.0 --port 8000 --reload
pause
