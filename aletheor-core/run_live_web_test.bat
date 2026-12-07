@echo off
title ALETHEOR AI - Live Web Threat Inspector
echo =====================================================================
echo  ALETHEOR AI - KIEM TRA TRANG WEB THAT TREN INTERNET
echo =====================================================================
cd /d "%~dp0backend"
if "%~1"=="" (
    python test_live_web.py
) else (
    python test_live_web.py "%~1"
)
pause
