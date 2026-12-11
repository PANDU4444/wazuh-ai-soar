@echo off
setlocal
rem Starts the SOAR Control Panel without a console window. It needs Python 3.9 or newer: when this computer has none, this file
rem offers to install it (with winget, for this user only). The first start of the app gets its window toolkit (Qt, about 80 MB)
rem by itself, into a folder of its own for this user.
cd /d "%~dp0"
set "APP=%~dp0soar_control_panel.py"
set "CHECK=import sys; sys.exit(sys.version_info < (3, 9))"
set "PY="
set "TRIED="

:look
rem the Python launcher takes the newest Python
py -3 -c "%CHECK%" >nul 2>nul
if %errorlevel% equ 0 goto launcher
rem python on the PATH. The Microsoft Store puts a stand-in there that only opens the Store: it fails this test
python -c "%CHECK%" >nul 2>nul
if %errorlevel% equ 0 for /f "delims=" %%i in ('where python 2^>nul') do (
    set "PY=%%i"
    goto found
)
rem where Python installs itself, also when it is not on the PATH (just installed, for example): the newest first
for /l %%v in (20,-1,9) do call :try "%LOCALAPPDATA%\Programs\Python\Python3%%v\python.exe"
for /l %%v in (20,-1,9) do call :try "%ProgramFiles%\Python3%%v\python.exe"
for /d %%d in ("%LOCALAPPDATA%\Python\pythoncore-3*") do call :try "%%~d\python.exe"
if defined PY goto found
goto none

:try
if defined PY exit /b
if not exist "%~1" exit /b
"%~1" -c "%CHECK%" >nul 2>nul
if %errorlevel% equ 0 set "PY=%~1"
exit /b

:launcher
where pyw >nul 2>nul
if %errorlevel% equ 0 (
    start "" pyw -3 "%APP%"
) else (
    start "" /min py -3 "%APP%"
)
exit /b 0

:found
rem without a console window when there is a pythonw.exe next to it
for %%i in ("%PY%") do set "PYW=%%~dpipythonw.exe"
if exist "%PYW%" (
    start "" "%PYW%" "%APP%"
) else (
    start "" /min "%PY%" "%APP%"
)
exit /b 0

:none
echo.
echo   The SOAR Control Panel needs Python 3.9 or newer. This computer does not have it.
if defined TRIED goto manual
where winget >nul 2>nul
if %errorlevel% neq 0 goto manual
echo   This file can install it now: Python 3.13, for your user only, with winget (the installer of Windows).
echo   It takes a minute or two and about 100 MB, and accepts the licence of Python (the PSF License).
echo.
choice /c YN /n /m "  Install Python now? Y = yes, N = no: "
if %errorlevel% neq 1 goto manual
set "TRIED=1"
echo.
winget install --id Python.Python.3.13 --exact --source winget --scope user --silent --accept-source-agreements --accept-package-agreements
goto look

:manual
if defined TRIED echo   Installing it did not work. The lines above say why.
echo.
echo   Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH" there.
echo   Then double-click this file again.
echo.
pause
exit /b 1
