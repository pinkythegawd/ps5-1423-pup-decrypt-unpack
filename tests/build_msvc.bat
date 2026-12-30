@echo off
rem ---------------------------------------------------------------------------
rem modified for 14.23 by MikePinku (pinkythegawd)
rem Build the PC-side test harnesses with MSVC (no PS5 SDK required).
rem   tests\bin\pup_tool_test.exe   - full payload, shimmed (CLI / logging)
rem   tests\bin\pup_tool_kernel.exe - KERNEL_ONLY=1 variant
rem   tests\bin\test_extract.exe    - extract_pup() on a .dec file
rem   tests\bin\test_decrypt.exe    - mock /dev/pup_update0 oracle end-to-end
rem   tests\bin\test_inflate.exe    - inflate.h against a .zlib + .out pair
rem   tests\bin\test_pager_table.exe - SELF pager offset table lookup
rem
rem Usage: tests\build_msvc.bat
rem Needs: "Build Tools for Visual Studio" (C++ workload) or cl.exe in PATH.
rem ---------------------------------------------------------------------------
setlocal EnableExtensions
set "TEST_DIR=%~dp0"
set "PROJ_DIR=%TEST_DIR%.."
set "SHIM_DIR=%TEST_DIR%shim"
set "OUT=%TEST_DIR%bin"
set "COMMON=/nologo /W3 /O2 /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_DEPRECATE /Dpread=mock_pread /I "%PROJ_DIR%" /I "%SHIM_DIR%""

where cl >nul 2>nul
if not errorlevel 1 goto :have_cl

set "VCVARS="
if exist "%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" (
  for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property installationPath 2^>nul`) do (
    if exist "%%i\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=%%i\VC\Auxiliary\Build\vcvars64.bat"
  )
)
if not defined VCVARS (
  for /d %%d in ("%ProgramFiles(x86)%\Microsoft Visual Studio\*" "%ProgramFiles%\Microsoft Visual Studio\*") do (
    for /f "delims=" %%f in ('dir /b /s "%%~d\vcvars64.bat" 2^>nul') do if not defined VCVARS set "VCVARS=%%f"
  )
)
if not defined VCVARS (
  echo [ERROR] MSVC cl.exe not found.
  echo         Install "Build Tools for Visual Studio" with the "Desktop development with C++" workload.
  exit /b 1
)
call "%VCVARS%" >nul
if errorlevel 1 (
  echo [ERROR] vcvars64.bat failed: "%VCVARS%"
  exit /b 1
)

:have_cl
if not exist "%OUT%" mkdir "%OUT%"
cd /d "%OUT%" || exit /b 1

echo === pup_tool.c (full) ===
cl %COMMON% /c "%PROJ_DIR%\pup_tool.c" /Fo:pup_tool.obj || exit /b 1

echo === pup_tool.c (KERNEL_ONLY=1) ===
cl %COMMON% /DKERNEL_ONLY=1 /c "%PROJ_DIR%\pup_tool.c" /Fo:pup_tool_kernel.obj || exit /b 1

echo === tests: test_extract.c ===
cl %COMMON% /c "%TEST_DIR%test_extract.c" /Fo:test_extract.obj || exit /b 1

echo === tests: test_decrypt.c ===
cl %COMMON% /c "%TEST_DIR%test_decrypt.c" /Fo:test_decrypt.obj || exit /b 1

echo === tests: test_inflate.c ===
cl /nologo /W3 /O2 /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_DEPRECATE /I "%PROJ_DIR%" /c "%TEST_DIR%test_inflate.c" /Fo:test_inflate.obj || exit /b 1

echo === tests: test_pager_table.c ===
cl /nologo /W3 /O2 /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_DEPRECATE /I "%PROJ_DIR%" /I "%SHIM_DIR%" /c "%TEST_DIR%test_pager_table.c" /Fo:test_pager_table.obj || exit /b 1

echo === tests: shim.c ===
cl /nologo /W3 /O2 /D_CRT_SECURE_NO_WARNINGS /D_CRT_NONSTDC_NO_DEPRECATE /I "%SHIM_DIR%" /c "%SHIM_DIR%\shim.c" /Fo:shim.obj || exit /b 1

echo === link ===
link /nologo /OUT:pup_tool_test.exe pup_tool.obj shim.obj || exit /b 1
link /nologo /OUT:pup_tool_kernel.exe pup_tool_kernel.obj shim.obj || exit /b 1
link /nologo /OUT:test_extract.exe test_extract.obj shim.obj || exit /b 1
link /nologo /OUT:test_decrypt.exe test_decrypt.obj shim.obj || exit /b 1
link /nologo /OUT:test_inflate.exe test_inflate.obj || exit /b 1
link /nologo /OUT:test_pager_table.exe test_pager_table.obj || exit /b 1

echo === BUILD OK: %OUT% ===
