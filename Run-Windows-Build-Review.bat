@echo off
setlocal
:: Windows Build Review v3.0.0 - launcher
:: Self-elevates, runs Windows-Build-Review.ps1 with ExecutionPolicy Bypass and
:: forwards any arguments, e.g.:
::   Run-Windows-Build-Review.bat -AllFormats -OutputPath C:\Reviews
:: Set NOPAUSE=1 to skip the closing prompt (useful for automation).

set "SCRIPT=%~dp0Windows-Build-Review.ps1"
if not exist "%SCRIPT%" (
    echo [!] Windows-Build-Review.ps1 not found next to this launcher:
    echo     %~dp0
    if not defined NOPAUSE pause
    exit /b 64
)

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [!] Not running as Administrator. Requesting elevation...
    if "%~1"=="" (
        powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    ) else (
        powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
    )
    if errorlevel 1 (
        echo [!] Elevation was cancelled or failed. Continuing without admin rights - results will be incomplete.
    ) else (
        exit /b 0
    )
)

:: Elevated shells start in System32; run from the script folder so reports land here by default.
pushd "%~dp0"
echo [*] Running Windows Build Review v3.0.0...
echo.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" %*
set "RC=%errorlevel%"
popd

echo.
if "%RC%"=="0" echo [+] Completed - no Critical or High findings.
if "%RC%"=="1" echo [!] Exit code 1 - High severity findings present (or PowerShell rejected an argument; see output above).
if "%RC%"=="2" echo [!] Completed - Critical severity findings present.
echo [*] Reports are saved in %~dp0 unless -OutputPath was given.
echo.
if not defined NOPAUSE pause
exit /b %RC%
