@echo off
setlocal
title Zyxel EX3501-T0 Root Araci
cd /d "%~dp0"

echo ============================================================
echo   Zyxel EX3501-T0 Root Araci
echo ============================================================
echo.

:: ---- 1) Python var mi? ----
set "PY=python"
where python >nul 2>&1
if not errorlevel 1 goto :python_ok

set "PY=py"
where py >nul 2>&1
if not errorlevel 1 goto :python_ok

echo [!] Python bulunamadi. Kurulum deneniyor...
echo.
where winget >nul 2>&1
if errorlevel 1 goto :no_winget

echo [i] winget ile Python kuruluyor...
winget install -e --id Python.Python.3.12 --accept-source-agreements --accept-package-agreements
if errorlevel 1 goto :winget_fail
echo [+] Python kuruldu. Yeni PATH icin bu pencereyi kapatip tekrar acin.
pause
exit /b 0

:no_winget
echo [-] Python ve winget bulunamadi.
echo     Lutfen https://python.org adresinden Python 3.10+ indirip kurun.
echo     Kurulum sirasinda "Add Python to PATH" kutusunu isaretleyin.
pause
exit /b 1

:winget_fail
echo [-] winget kurulumu basarisiz.
echo     Lutfen https://python.org adresinden Python 3.10+ indirip kurun.
echo     Kurulum sirasinda "Add Python to PATH" kutusunu isaretleyin.
pause
exit /b 1

:python_ok
echo [+] Python bulundu: %PY%
echo.

:: ---- 2) Bagimliliklari kur ----
echo [i] Bagimliliklar kontrol ediliyor / kuruluyor...
%PY% -m pip install --quiet --disable-pip-version-check -r requirements.txt
if errorlevel 1 (
    echo [!] pip kurulumunda sorun. Tekrar deneniyor -ayrilintili-...
    %PY% -m pip install -r requirements.txt
    if errorlevel 1 (
        echo.
        echo [-] Bagimliliklar kurulamadi. Yukaridaki hatayi kontrol edin.
        echo.
        pause
        exit /b 1
    )
)
echo [+] Bagimliliklar hazir.
echo.

:: ---- 3) Etkilesimli sihirbazi baslat ----
echo [i] Etkilesimli sihirbaz baslatiliyor...
echo.
%PY% ex3501_root.py
echo.
echo [!] Program kapandi. Cikis kodu: %errorlevel%
echo.
pause
endlocal
