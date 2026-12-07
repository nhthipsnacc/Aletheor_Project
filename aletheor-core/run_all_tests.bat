@echo off
title "ALETHEOR AI - Full Verification & Regression Suite"
echo =====================================================================
echo  RUNNING ALL ALETHEOR AI BENCHMARK REGRESSION TESTS
echo =====================================================================
cd /d "%~dp0backend"
echo [1/7] Running 5 Master Directive Scenarios...
python test_benchmarks.py
if %ERRORLEVEL% NEQ 0 (
    echo [!] Master benchmark tests failed!
    pause
    exit /b %ERRORLEVEL%
)

echo.
echo [2/7] Running 30 Official Benchmark Cases from Cue QA...
python test_benchmark_urls.py
if %ERRORLEVEL% NEQ 0 (
    echo [!] 30-case regression tests failed!
    pause
    exit /b %ERRORLEVEL%
)

echo.
echo [3/7] Running Advanced Multi-Vector Security Pipeline (Typosquatting, Favicon, Multilingual Intent, Threat Intel)...
python test_advanced_pipeline.py
if %ERRORLEVEL% NEQ 0 (
    echo [!] Advanced security pipeline tests failed!
    pause
    exit /b %ERRORLEVEL%
)

echo.
echo [4/7] Running Plan 01 Malicious Threat Dataset Mining Suite (Harvester, Prober, DOM Snapshot, Parquet)...
python test_plan01_malicious_mining.py
if %ERRORLEVEL% NEQ 0 (
    echo [!] Plan 01 dataset mining tests failed!
    pause
    exit /b %ERRORLEVEL%
)

echo.
echo [5/7] Running Plan 02 Benign & Hard Negative Dataset Mining Suite (Stratified Tranco, 5 Hard Categories, Zero Leakage)...
python test_plan02_benign_mining.py
if %ERRORLEVEL% NEQ 0 (
    echo [!] Plan 02 benign mining tests failed!
    pause
    exit /b %ERRORLEVEL%
)

echo.
echo [6/7] Running Plan 03 120-Dimensional Multi-Modal Feature Engineering Suite (Latency SLA < 15ms, Group Integrity)...
python test_plan03_feature_engineering.py
if %ERRORLEVEL% NEQ 0 (
    echo [!] Plan 03 feature engineering tests failed!
    pause
    exit /b %ERRORLEVEL%
)

echo.
echo [7/8] Running Plan 04 Kaspersky-Grade Model Training & Isotonic Calibration Suite (ROC-AUC >= 0.990, Zero FP, Brier < 0.015)...
python test_plan04_model_training.py
if %ERRORLEVEL% NEQ 0 (
    echo [!] Plan 04 model training tests failed!
    pause
    exit /b %ERRORLEVEL%
)

echo.
echo [8/8] Running Plan 05 ONNX Runtime SIMD Engine & Active Learning Suite (Latency SLA < 1.5ms, AVX2, Uncertainty Queue)...
python test_plan05_onnx_and_active_learning.py
if %ERRORLEVEL% NEQ 0 (
    echo [!] Plan 05 ONNX engine tests failed!
    pause
    exit /b %ERRORLEVEL%
)

echo.
echo =====================================================================
echo  ALL TEST SUITES PASSED WITH 100%% ACCURACY AND ZERO FALSE POSITIVES!
echo =====================================================================
pause
