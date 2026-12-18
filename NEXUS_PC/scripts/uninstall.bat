@echo off
setlocal
cd /d "%~dp0.."

echo [REMOTE 296] Stopping running agent if active...
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" agent.py --stop
) else (
    python agent.py --stop
)

echo [REMOTE 296] Removing user login Scheduled Task if present...
schtasks /Delete /TN "REMOTE_296_AGENT" /F 2>nul

echo [REMOTE 296] Uninstall complete. (Runtime files in storage\ were preserved.)
endlocal
