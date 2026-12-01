@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo 正在启动前锋热水器分钟级定时控制面板...
start "" http://127.0.0.1:8765
python app.py --port 8765
pause
