@echo off
title ALETHEOR AI - Production Machine Learning Training Pipeline
echo =====================================================================
echo  ALETHEOR AI - HUAN LUYEN MO HINH ENSEMBLE MACHINE LEARNING
echo  Architecture: Random Forest (300 Trees) + HistGradientBoosting
echo =====================================================================
cd /d "%~dp0backend"
python train_model.py
if %ERRORLEVEL% NEQ 0 (
    echo [!] Qua trinh huan luyen gap su co!
) else (
    echo.
    echo [✓] Da huan luyen va cap nhat model.joblib thanh cong!
)
pause
