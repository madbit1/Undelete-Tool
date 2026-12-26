@echo off
rem Double-click launcher for Undelete.
rem Uses pythonw.exe when available so no console window opens beside the GUI.
rem The app asks for administrator rights itself - raw disk access needs them.
cd /d "%~dp0"
where pythonw >nul 2>nul && start "" pythonw "%~dp0undelete.pyw" && exit /b
start "" python "%~dp0undelete.pyw"
