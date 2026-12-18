@echo off
setlocal
cd /d "%~dp0.."

if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" agent.py --debug
) else (
    python agent.py --debug
)
endlocal
