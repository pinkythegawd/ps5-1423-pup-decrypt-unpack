@echo off
rem ---------------------------------------------------------------------------
rem modified for 14.23 by MikePinku (pinkythegawd)
rem Based on the original build script by KernelKatio88, skydoy and OVERDRIVE.
rem Build the PS5 payloads on Windows:
rem   pup1423_decrypt_unpack.elf  (full payload)
rem   kernel1423_decrypt.elf      (KERNEL_ONLY=1)
rem
rem Native path : SDK win\prospero-clang.cmd (needs clang.exe in PATH)
rem Fallback    : WSL + make (Linux prospero-clang toolchain)
rem
rem SDK lookup : %PS5_PAYLOAD_SDK% (required).
rem ---------------------------------------------------------------------------
setlocal EnableExtensions
set "WORK_DIR=%~dp0"
if "%WORK_DIR:~-1%"=="\" set "WORK_DIR=%WORK_DIR:~0,-1%"
cd /d "%WORK_DIR%" || exit /b 1

if "%PS5_PAYLOAD_SDK%"=="" (
  echo [ERROR] PS5_PAYLOAD_SDK is not set.
  echo         Set PS5_PAYLOAD_SDK to your ps5-payload-sdk installation directory.
  exit /b 1
)
if not exist "%PS5_PAYLOAD_SDK%\bin" (
  echo [ERROR] ps5-payload-sdk not found: "%PS5_PAYLOAD_SDK%"
  echo         Set PS5_PAYLOAD_SDK to your SDK installation directory.
  exit /b 1
)

where clang >nul 2>nul
if not errorlevel 1 if exist "%PS5_PAYLOAD_SDK%\win\prospero-clang.cmd" goto :native

where wsl >nul 2>nul
if errorlevel 1 goto :no_compiler

echo [INFO] No Windows clang in PATH - building in WSL with make ...
set "WSL_SDK="
set "WSL_WORK="
for /f "usebackq delims=" %%i in (`wsl wslpath -a "%PS5_PAYLOAD_SDK%"`) do set "WSL_SDK=%%i"
for /f "usebackq delims=" %%i in (`wsl wslpath -a "%WORK_DIR%"`) do set "WSL_WORK=%%i"
if not defined WSL_SDK goto :no_compiler
if not defined WSL_WORK goto :no_compiler
wsl -e bash -c "cd '%WSL_WORK%' && export PS5_PAYLOAD_SDK='%WSL_SDK%' && make"
if errorlevel 1 exit /b %errorlevel%
echo Build complete: pup1423_decrypt_unpack.elf, kernel1423_decrypt.elf
exit /b 0

:native
set "CC=%PS5_PAYLOAD_SDK%\win\prospero-clang.cmd"
echo Compiling with "%CC%" ...
call "%CC%" -Wall -Werror -g -o pup1423_decrypt_unpack.elf pup_tool.c || exit /b 1
call "%CC%" -Wall -Werror -g -DKERNEL_ONLY=1 -o kernel1423_decrypt.elf pup_tool.c || exit /b 1
echo Build complete: pup1423_decrypt_unpack.elf, kernel1423_decrypt.elf
exit /b 0

:no_compiler
echo [ERROR] No compiler available: clang is not in PATH and WSL is not usable.
echo         Install LLVM/clang for Windows, enable WSL with clang, or build on
echo         Linux with the official ps5-payload-sdk:
echo           export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
echo           make
exit /b 1
