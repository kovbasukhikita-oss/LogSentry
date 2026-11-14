@echo off
rem =====================================================================
rem  LogSentry - One-Click Launcher for Windows
rem =====================================================================
title LogSentry - SRE Monitoring and Anomaly Detection

cd /d "%~dp0"

set "VENV_DIR=%TEMP%\LogSentry_venv"

echo =====================================================================
echo  [LogSentry] Starting SRE Monitoring and Anomaly Detection
echo =====================================================================
echo.

if not exist "%VENV_DIR%\Scripts\activate.bat" (
    echo [*] Creating virtual environment in %VENV_DIR%...
    python -m venv "%VENV_DIR%"
    if errorlevel 1 (
        echo [ERROR] Python not found or failed to create venv.
        echo [ERROR] Please install Python 3.10+ and check 'Add Python to PATH'.
        goto :error
    )

    echo [*] Activating environment...
    call "%VENV_DIR%\Scripts\activate.bat"

    echo [*] Installing dependencies from offline package cache...
    pip install --no-index --find-links="%~dp0offline_packages" -r requirements.txt
    if errorlevel 1 (
        echo [WARNING] Offline installation failed. Trying online install via PyPI...
        pip install -r requirements.txt
        if errorlevel 1 (
            echo [ERROR] Failed to install dependencies.
            goto :error
        )
    )
    echo [*] Dependencies installed successfully!
) else (
    echo [*] Found existing environment: %VENV_DIR%
    call "%VENV_DIR%\Scripts\activate.bat"
)

echo.
echo =====================================================================
echo  [*] Launching LogSentry Web Dashboard...
echo  [*] Opening: http://localhost:8501
echo =====================================================================
echo.

streamlit run app.py --server.port=8501
goto :end

:error
echo.
echo [!] Launch aborted due to errors above.
echo.

:end
echo.
pause