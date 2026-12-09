@echo off
chcp 65001 >nul
title TMail v4 Windows 一键部署 (免 Node.js)
if exist "%USERPROFILE%\.local\bin\python3.14.exe" (
    "%USERPROFILE%\.local\bin\python3.14.exe" "%~dp0scripts\deploy_no_node.py"
) else (
    python "%~dp0scripts\deploy_no_node.py"
)
echo.
pause
