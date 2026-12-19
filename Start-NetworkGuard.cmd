@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    echo Creating a project environment. First run requires Python and internet access.
    where py >nul 2>nul
    if not errorlevel 1 (
        py -m venv .venv || goto failed
    ) else (
        python -m venv .venv || goto failed
    )
)
if not exist ".venv\networkguard-v18-installed" (
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt || goto failed
    echo installed > ".venv\networkguard-v18-installed"
)
".venv\Scripts\python.exe" -m streamlit run app.py --server.address 127.0.0.1
if errorlevel 1 goto failed
exit /b 0
:failed
echo Setup failed. Install Python 3.12 or use the manual setup in README.md.
pause
exit /b 1
