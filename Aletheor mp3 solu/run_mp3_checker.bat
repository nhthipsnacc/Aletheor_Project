@echo off
setlocal
cd /d "%~dp0backend"

if not exist "%~dp0.env" (
    if exist "%~dp0.env.example" (
        copy /Y "%~dp0.env.example" "%~dp0.env" >nul
        echo [i] Da tao file .env tu .env.example. Hay them GEMINI_API_KEY truoc khi dung AI.
    )
)

where python >nul 2>nul
if errorlevel 1 (
    echo [L] Khong tim thay Python. Cai dat Python 3.10+ roi chay lai.
    pause
    exit /b 1
)

echo [i] Dang khoi dong Aletheor MP3 Checker tren http://127.0.0.1:8200
python -m uvicorn main:app --host 127.0.0.1 --port 8200
endlocal
