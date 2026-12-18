@echo off
setlocal
cd /d "%~dp0.."

if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" agent.py --stop
) else (
    python agent.py --stop
)
endlocal
