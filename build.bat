@echo off
REM Build script for VMI Monitor on Windows
REM This script sets up the build environment and compiles the project

echo ========================================
echo VMI Monitor Build Script
echo ========================================
echo.

REM Check if CMake is available
cmake --version >nul 2>&1
if %errorlevel% neq 0 (
    echo ERROR: CMake not found. Please install CMake and add it to PATH.
    echo Download from: https://cmake.org/download/
    pause
    exit /b 1
)

REM Check if we're in the right directory
if not exist "CMakeLists.txt" (
    echo ERROR: CMakeLists.txt not found. Please run this script from the project root.
    pause
    exit /b 1
)

REM Create build directory
if not exist "build" (
    echo Creating build directory...
    mkdir build
)

cd build

echo Configuring project with CMake...
cmake .. -G "MinGW Makefiles"
if %errorlevel% neq 0 (
    echo ERROR: CMake configuration failed.
    echo Make sure you have MinGW or Visual Studio installed.
    pause
    exit /b 1
)

echo.
echo Building project...
cmake --build .
if %errorlevel% neq 0 (
    echo ERROR: Build failed.
    pause
    exit /b 1
)

echo.
echo ========================================
echo Build completed successfully!
echo ========================================
echo.
echo Executable location: build\vmi_monitor.exe
echo.
echo To test the build:
echo   build\vmi_monitor.exe --help
echo.
echo For usage instructions, see:
echo   docs\USER_MANUAL.md
echo.
pause
