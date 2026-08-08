@echo off
title AXC UID BYPASS DASHBOARD
color 0B

echo.
echo ================================================
echo    🚀 AXC UID BYPASS DASHBOARD
echo    Version 2.0
echo ================================================
echo.

:: Check Python
echo [1/4] Checking Python...
python --version >nul 2>&1
if errorlevel 1 (
    echo ❌ Python is not installed or not in PATH!
    echo Please install Python 3.8+ and try again.
    pause
    exit /b 1
)
echo ✅ Python found

:: Kill any existing process on port 5000
echo [2/4] Cleaning port 5000...
for /f "tokens=5" %%a in ('netstat -ano ^| findstr :5000 ^| findstr LISTENING') do (
    echo Killing process %%a on port 5000
    taskkill /PID %%a /F >nul 2>&1
)

:: Install dependencies
echo [3/4] Installing dependencies...
pip install flask mitmproxy requests protobuf-decoder pycryptodome -q
if errorlevel 1 (
    echo ⚠️ Some dependencies failed, continuing...
)

:: Start the Flask server
echo [4/4] Starting Dashboard Server...
start "AXC DASHBOARD" cmd /c "python app.py"

:: Wait for server
echo Waiting for server to start...
timeout /t 3 /nobreak >nul

:: Check if server is running
curl -s http://localhost:5000/health >nul 2>&1
if errorlevel 1 (
    echo ❌ Server failed to start. Check the server window for errors.
    echo.
    echo Try running manually: python app.py
    pause
    exit /b 1
)

:: Open browser
start http://localhost:5000

echo.
echo ================================================
echo    ✅ DASHBOARD IS RUNNING!
echo    📊 http://localhost:5000
echo    🔌 Proxy Port: 8080
echo ================================================
echo.
echo Press any key to close this window...
pause >nul