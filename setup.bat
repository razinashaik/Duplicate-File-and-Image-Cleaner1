@echo off
REM One-click setup for StegoGuard (Windows). Run from the project folder.
cd /d "%~dp0"
if not exist .venv (
  echo [*] Creating virtual environment .venv ...
  python -m venv .venv || (echo [!] Python not found on PATH & exit /b 1)
)
echo [*] Installing core requirements ...
.venv\Scripts\python -m pip install --upgrade pip
.venv\Scripts\python -m pip install -r requirements.txt || exit /b 1
echo [*] Training fusion detector ...
.venv\Scripts\python experiments\train_fusion_detector.py || exit /b 1
echo.
echo [+] Setup complete. Run the GUI with:  .venv\Scripts\python gui.py
echo     Optional CNN branch:  .venv\Scripts\python -m pip install -r requirements-torch.txt
