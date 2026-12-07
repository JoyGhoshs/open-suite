@echo off
rem Dev build for 64-bit Windows in plain cmd.exe: no Git Bash, no WSL needed.
rem Equivalent to build.sh (a lean ~10 MB dev jar, no bundled scan engine).
setlocal enabledelayedexpansion
cd /d "%~dp0"

rem Prefer the pinned portable JDK (fetch-jdk.sh), so the dev build matches the
rem toolchain the release and the Windows package use. Falls back to a JDK on
rem PATH if jdk\ is absent. fetch-jdk.sh itself needs Git Bash to run; without
rem it, install a JDK (25) yourself and make sure javac.exe is on PATH.
set "JAVAC=javac"
set "JARTOOL=jar"
if exist "%~dp0jdk\bin\javac.exe" (
    set "JAVA_HOME=%~dp0jdk"
    set "PATH=%~dp0jdk\bin;%PATH%"
)

rem Start from an empty build\ so nothing left by an earlier build, or by the
rem Windows packaging (its runtime and staging directories live under build\),
rem is packed into the jar.
if exist build rmdir /s /q build
mkdir build
if not exist dist mkdir dist

rem Open Suite's own engine add-on (tools\build-gate.sh) needs Git Bash
rem (find, mktemp, cygpath). If engine\ holds a fetched ZAP jar and you want
rem the add-on rebuilt too, run that script yourself in Git Bash first; this
rem one only compiles Open Suite.

echo Compiling...
dir /s /b src\*.java > build\sources.txt
"%JAVAC%" -d build -cp "lib\*;build" @build\sources.txt
if errorlevel 1 (
    echo Compilation failed.
    exit /b 1
)
del build\sources.txt

echo Copying resources...
mkdir build\opensuite\ui\icons 2>nul
copy /y src\opensuite\ui\icons\*.png build\opensuite\ui\icons\ >nul 2>nul

echo Unpacking vendored jars...
pushd build
for %%j in (..\lib\*.jar) do "%JARTOOL%" xf "%%j"
del /q META-INF\*.SF META-INF\*.DSA META-INF\*.RSA 2>nul
popd

echo Main-Class: opensuite.ui.Main> "%TEMP%\opensuite-manifest.txt"
"%JARTOOL%" cfm dist\opensuite.jar "%TEMP%\opensuite-manifest.txt" -C build .
del "%TEMP%\opensuite-manifest.txt"

echo.
echo Built dist\opensuite.jar
echo Run it with:  java -jar dist\opensuite.jar
endlocal
