@echo off
rem push_and_run.bat — dfcanary-arm64'yi cihaza itip info + xfrm modlarini calistirir.
rem Kullanim:  tools\dfcanary\push_and_run.bat          (tek cihaz)
rem            tools\dfcanary\push_and_run.bat <serial>  (coklu cihaz)
setlocal
set ADBARGS=
if not "%~1"=="" set ADBARGS=-s %~1

set HERE=%~dp0
set ROOT=%HERE%..\..
set BIN=%HERE%dfcanary-arm64
set OUTDIR=%ROOT%\reports
if not exist "%OUTDIR%" mkdir "%OUTDIR%"
set OUT=%OUTDIR%\dfcanary-report.txt

if not exist "%BIN%" (
  echo HATA: %BIN% bulunamadi. Depo eksik olabilir.
  exit /b 1
)

echo Cihaza itiliyor...
adb %ADBARGS% push "%BIN%" /data/local/tmp/dfcanary || exit /b 1
adb %ADBARGS% shell chmod 755 /data/local/tmp/dfcanary

(
  echo === dfcanary raporu ===
  echo --- info ---
  adb %ADBARGS% shell /data/local/tmp/dfcanary info
  echo.
  echo --- xfrm izole netns ---
  adb %ADBARGS% shell /data/local/tmp/dfcanary xfrm
  echo.
  echo --- dmesg son satirlari ---
  adb %ADBARGS% shell "dmesg | tail -15"
) > "%OUT%"

type "%OUT%"
echo.
echo Rapor: %OUT%
exit /b 0
