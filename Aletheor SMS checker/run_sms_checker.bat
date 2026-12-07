@echo off
setlocal
cd /d "%~dp0backend"

if not exist ".env" (
    if exist "..\.env.example" (
        copy /Y "..\.env.example" ".env" >nul
        echo [i] Da tao file .env tu .env.example. Hay them GEMINI_API_KEY truoc khi dung AI.
    )
)

where python >nul 2>nul
if errorlevel 1 (
    echo [L] Khong tim thay Python. Cai dat Python 3.10+ roi chay lai.
    pause
    exit /b 1
)

echo [i] Dang khoi dong Aletheor SMS Checker tren http://127.0.0.1:8100
python -m uvicorn main:app --host 127.0.0.1 --port 8100
endlocal
