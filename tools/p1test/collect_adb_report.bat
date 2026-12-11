@echo off
rem Collect the P1 device report over USB debugging (adb) - Windows.
rem Usage: tools\p1test\collect_adb_report.bat [output.txt]
rem ASCII only (PowerShell/cmd safe). Read-only except pushing binaries
rem to /data/local/tmp.
setlocal enabledelayedexpansion
cd /d "%~dp0..\.."

set OUT=%1
if "%OUT%"=="" set OUT=reports\p1test-device-report.txt
set ADB=adb
set PKG=com.matepadair.p1test
if not exist reports mkdir reports

> "%OUT%" echo == DirtyFrag Legacy P1 device report ==
>>"%OUT%" echo == generated: %DATE% %TIME%
>>"%OUT%" echo.

>>"%OUT%" echo == [0] adb devices ==
call :cap adb devices -l

>>"%OUT%" echo.
>>"%OUT%" echo == [1] device properties ==
call :cap adb shell "getprop ro.product.model & getprop ro.product.device & getprop ro.build.version.release & getprop ro.build.version.sdk & getprop ro.build.display.id"

>>"%OUT%" echo.
>>"%OUT%" echo == [2] kernel ==
call :cap adb shell "uname -a"
call :cap adb shell "cat /proc/version"

>>"%OUT%" echo.
>>"%OUT%" echo == [3] p1canary push + info + selftest + stress ==
call :cap adb push tools\p1canary\p1canary-arm64 /data/local/tmp/p1canary
call :cap adb shell "chmod 755 /data/local/tmp/p1canary && /data/local/tmp/p1canary info"
call :cap adb shell "/data/local/tmp/p1canary --selftest"
call :cap adb shell "/data/local/tmp/p1canary --stress 20000"

>>"%OUT%" echo.
>>"%OUT%" echo == [4] test app presence ==
call :cap adb shell "pm path %PKG%"
call :cap adb shell "dumpsys package %PKG%"

>>"%OUT%" echo.
>>"%OUT%" echo == [5] pull app report (open the P1 Test app first) ==
adb pull "/sdcard/Android/data/%PKG%/files/p1-test-report.txt" "%TEMP%\p1-test-report.txt" >>"%OUT%" 2>&1
if exist "%TEMP%\p1-test-report.txt" (
  type "%TEMP%\p1-test-report.txt" >>"%OUT%"
) else (
  >>"%OUT%" echo (report not found - open the P1 Test app first, then rerun)
)

>>"%OUT%" echo.
>>"%OUT%" echo == [6] logcat P1TEST ==
call :cap adb logcat -d -s P1TEST: *:S

>>"%OUT%" echo.
>>"%OUT%" echo == [7] dfcanary legacy probe (optional) ==
call :cap adb push tools\dfcanary\dfcanary-arm64 /data/local/tmp/dfcanary
call :cap adb shell "chmod 755 /data/local/tmp/dfcanary && /data/local/tmp/dfcanary info"

>>"%OUT%" echo.
>>"%OUT%" echo == done ==
echo report saved: %OUT%
exit /b 0

:cap
echo --- %* ---
>>"%OUT%" echo --- %* ---
%* >>"%OUT%" 2>&1
exit /b 0
