@echo off
TITLE AuthVault Backend Launcher
SETLOCAL

echo [1/3] Checking Dependencies...
pip install fastapi uvicorn passlib[argon2] pydantic[email] --quiet
if %errorlevel% neq 0 (
echo [ERROR] Failed to install dependencies. Check your internet connection.
pause
exit /b
)

echo [2/3] Looking for ngrok...
ngrok --version >nul 2>&1
if %errorlevel% neq 0 (
echo [TIP] ngrok not found. For global access, download it from ngrok.com
)

echo [3/3] Launching AuthVault Server...
cls
python main.py
pause