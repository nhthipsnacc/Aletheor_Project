@echo off
title ALETHEOR AI - Mock Phishing Lab (Port 8080)
echo =====================================================================
echo  ALETHEOR AI - CONTROLLED FORENSIC PHISHING LAB
echo  Port: 8080 ^| Dashboard: http://localhost:8080
echo =====================================================================
cd /d "%~dp0mock_phishing_lab"
python run_mocks.py
pause
