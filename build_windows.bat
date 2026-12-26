@echo off
REM ============================================================
REM  Cherry - Advanced Binary Analysis Framework
REM  Windows build script (produces cherry.exe + cherry-gui.exe)
REM ============================================================
REM  Requirements (any ONE toolchain):
REM    * Visual Studio 2022 (MSVC) with "Desktop development with C++"
REM    * OR MinGW-w64 (gcc/g++)
REM  Plus (optional features):
REM    * Qt6 (Widgets, OpenGLWidgets)   -> GUI
REM    * SQLite3                         -> signature DB
REM    * Rust (cargo)                    -> FFI acceleration
REM ============================================================

set BUILD_DIR=build-win

echo [1/3] Configuring with CMake...
cmake -B %BUILD_DIR% ^
      -DCHERRY_BUILD_GUI=ON ^
      -DCHERRY_BUILD_SQLITE=ON ^
      -DCHERRY_BUILD_RUST=OFF ^
      -DCHERRY_BUILD_TESTS=ON ^
      -DCMAKE_BUILD_TYPE=Release
if errorlevel 1 (
    echo CMake configure failed. Ensure CMake + a C++ toolchain are installed.
    exit /b 1
)

echo [2/3] Building...
cmake --build %BUILD_DIR% --config Release
if errorlevel 1 (
    echo Build failed.
    exit /b 1
)

echo [3/3] Done.
echo.
echo Binaries:
echo   %BUILD_DIR%\Release\cherry.exe       (CLI)
echo   %BUILD_DIR%\gui\Release\cherry-gui.exe  (GUI, if Qt6 found)
echo.
echo You can now run:  cherry.exe analyze C:\path\to\binary.exe
