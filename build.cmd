@echo off
rem Build or run SecureVault AI on Windows: `build.cmd run -p sv-app`, `build.cmd test --workspace`.
rem llama.cpp (Vulkan) needs MSVC + Ninja, LLVM (libclang) and the Vulkan SDK, and a short
rem target folder: MSBuild fails on paths over 260 characters.
setlocal
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
set "VSDIR="
if exist "%VSWHERE%" for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%i"
if not defined VSDIR set "VSDIR=%ProgramFiles(x86)%\Microsoft Visual Studio\2022\BuildTools"
if not exist "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" (echo Visual Studio C++ build tools not found. & exit /b 1)
call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" >nul 2>nul
rem A terminal opened before the SDK was installed lacks VULKAN_SDK: read the system value.
if not defined VULKAN_SDK for /f "tokens=2,*" %%a in ('reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment" /v VULKAN_SDK 2^>nul ^| find "VULKAN_SDK"') do set "VULKAN_SDK=%%b"
if not defined VULKAN_SDK (echo VULKAN_SDK is not set: install the Vulkan SDK ^(winget install KhronosGroup.VulkanSDK^). & exit /b 1)
if not defined LIBCLANG_PATH set "LIBCLANG_PATH=%ProgramFiles%\LLVM\bin"
if not defined CARGO_TARGET_DIR set "CARGO_TARGET_DIR=C:\svt"
set CMAKE_GENERATOR=Ninja
set CC=cl
set CXX=cl
set "PATH=%VULKAN_SDK%\Bin;%PATH%"
cd /d "%~dp0"
cargo %*
