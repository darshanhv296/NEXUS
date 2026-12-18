@echo off
setlocal
cd /d "%~dp0.."

echo [REMOTE 296] Setting up Python 3.11 virtual environment...
if not exist ".venv\Scripts\python.exe" (
    py -3.11 -m venv .venv 2>nul
    if errorlevel 1 (
        python -m venv .venv
    )
)

call ".venv\Scripts\activate.bat"
python -m pip install --upgrade pip
pip install -r requirements.txt

echo.
set /p REGISTER_STARTUP="Register REMOTE 296 to start automatically at user login (headless, non-admin)? [y/N]: "
if /i "%REGISTER_STARTUP%"=="y" (
    schtasks /Create /TN "REMOTE_296_AGENT" /TR "\"%~dp0..\.venv\Scripts\pythonw.exe\" \"%~dp0..\agent.py\"" /SC ONLOGON /RL LIMITED /F
    if errorlevel 1 (
        echo Failed to register Scheduled Task. You can start manually with scripts\start_debug.bat.
    ) else (
        echo Registered Scheduled Task REMOTE_296_AGENT for current user login.
    )
)

echo [REMOTE 296] Installation complete.
endlocal
