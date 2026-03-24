@echo off
title PhishGuard Setup
color 0A
echo.
echo  =============================================
echo   PhishGuard — Auto Setup
echo  =============================================
echo.

REM ── Step 1: Open Chrome to extensions page ────────────────────────────────
echo [1/3] Opening Chrome Developer Extensions page...
start "" "chrome.exe" "chrome://extensions/"
timeout /t 2 /nobreak >nul

REM ── Step 2: Open the extension folder for easy drag-and-drop reference ───
echo [2/3] Opening extension folder...
start "" explorer.exe "%~dp0extension"
timeout /t 1 /nobreak >nul

REM ── Step 3: Start the backend server ─────────────────────────────────────
echo [3/3] Starting PhishGuard backend...
echo.
echo  NOTE: In Chrome extensions page:
echo   1. Enable "Developer mode" (top-right toggle)
echo   2. Click "Load unpacked"
echo   3. Select this folder: %~dp0extension
echo   4. Click "Select Folder"
echo.
echo  Backend starting on http://localhost:8000
echo  Press Ctrl+C to stop the backend.
echo.

cd /d "%~dp0backend"

REM Try pip install first
pip install -r requirements.txt -q 2>nul

REM Start the server
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000

pause
