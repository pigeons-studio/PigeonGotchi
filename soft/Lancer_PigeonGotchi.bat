@echo off
title PigeonGotchi
cd /d "%~dp0"
start "" /min cmd /c "timeout /t 2 /nobreak >nul & start http://127.0.0.1:8077"
python server.py COM7 8077
pause
