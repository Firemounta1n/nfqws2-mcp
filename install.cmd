@echo off
setlocal
cd /d "%~dp0" || exit /b 1
python -c "import sys,tkinter;sys.exit(0 if sys.version_info >= (3, 11) else 1)" || goto :fail
if not exist ".venv\Scripts\python.exe" (
    python -m venv .venv || goto :fail
)
".venv\Scripts\python.exe" -m pip install --only-binary=:all: -r requirements.txt || goto :fail
".venv\Scripts\python.exe" -B -X utf8 -m unittest discover -s tests || goto :fail
echo Ready. Run setup.cmd to connect your panel.
exit /b 0
:fail
echo Check Python 3.11+ with Tk and pip, package access and test output.
pause
exit /b 1
