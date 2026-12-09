@echo off
chcp 65001 >nul
title TMail v4 本地启动预览 (免 Node.js)
start "" "http://127.0.0.1:8787"
if exist "%USERPROFILE%\.local\bin\python3.14.exe" (
    "%USERPROFILE%\.local\bin\python3.14.exe" "%~dp0scripts\local_preview.py" 8787
) else (
    python "%~dp0scripts\local_preview.py" 8787
)
pause
