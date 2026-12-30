@echo off
rem ---------------------------------------------------------------------------
rem modified for 14.23 by MikePinku (pinkythegawd)
rem Build the PC-side test harnesses with MSVC (see tests\build_msvc.bat).
rem
rem Produces in tests\bin\:
rem   pup_tool_test.exe     - full payload (shimmed)   -h / -d / -i / -o
rem   pup_tool_kernel.exe   - KERNEL_ONLY=1 variant
rem   test_extract.exe      - test_extract.exe <file.dec> <out-dir>
rem   test_decrypt.exe      - mock oracle end-to-end (run in mock\run)
rem   test_inflate.exe      - test_inflate.exe in.zlib expected.bin out_len
rem   test_pager_table.exe  - SELF pager offset table lookup
rem
rem End-to-end mock test:  python tests\run_mock_test.py
rem ---------------------------------------------------------------------------
call "%~dp0tests\build_msvc.bat"
if errorlevel 1 exit /b %errorlevel%
echo.
echo Next: python tests\run_mock_test.py
exit /b 0
