@echo off
echo ============================================================
echo   Project Fenrir - Network Threat Monitoring System
echo ============================================================
echo.
echo Checking Python installation...
python --version
if errorlevel 1 (
    echo ERROR: Python not found! Please install Python 3.10+
    pause
    exit /b 1
)
echo.
echo Checking dependencies...
python -c "import scapy, streamlit, sklearn" 2>nul
if errorlevel 1 (
    echo WARNING: Some dependencies are missing!
    echo Installing dependencies...
    pip install -r requirements.txt
)
echo.
echo ============================================================
echo   IMPORTANT: Run this script as Administrator!
echo ============================================================
echo.
echo Starting Project Fenrir system...
echo.
python main.py
pause



