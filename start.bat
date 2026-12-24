@echo off
setlocal enabledelayedexpansion
title Zyxel EX3501-T0 Root Araci
cd /d "%~dp0"

echo ============================================================
echo   Zyxel EX3501-T0 Root Araci
echo ============================================================
echo.

:: ---- 1) Python var mi? ----
set "PY=python"
where python >nul 2>&1
if errorlevel 1 (
    set "PY=py"
    where py >nul 2>&1
    if errorlevel 1 (
        echo [!] Python bulunamadi. Kurulum deneniyor...
        echo.
        where winget >nul 2>&1
        if not errorlevel 1 (
            echo [i] winget ile Python kuruluyor...
            winget install -e --id Python.Python.3.12 --accept-source-agreements --accept-package-agreements
            if errorlevel 1 (
                echo [-] winget kurulumu basarisiz.
                echo     Lutfen https://python.org adresinden Python 3.10+ indirip kurun.
                echo     Kurulum sirasinda "Add Python to PATH" kutusunu isaretleyin.
                pause
                exit /b 1
            )
        ) else (
            echo [-] Python ve winget bulunamadi.
            echo     Lutfen https://python.org adresinden Python 3.10+ indirip kurun.
            echo     Kurulum sirasinda "Add Python to PATH" kutusunu isaretleyin.
            pause
            exit /b 1
        )
        echo [+] Python kuruldu. Yeni PATH icin bu pencereyi kapatip tekrar acin.
        pause
        exit /b 0
    )
)

echo [+] Python bulundu: !PY!
echo.

:: ---- 2) Bagimliliklari kur ----
echo [i] Bagimliliklar kontrol ediliyor / kuruluyor...
!PY! -m pip install --quiet --disable-pip-version-check -r requirements.txt
if errorlevel 1 (
    echo [!] pip kurulumunda sorun. Tekrar deneniyor (ayrilintili)...
    !PY! -m pip install -r requirements.txt
)
echo [+] Bagimliliklar hazir.
echo.

:: ---- 3) Etkilesimli sihirbazi baslat ----
echo [i] Etkilesimli sihirbaz baslatiliyor...
echo.
!PY! ex3501_root.py
echo.
pause
endlocal
