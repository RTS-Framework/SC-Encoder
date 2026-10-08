@echo off

echo ========== initialize Visual Studio environment ==========
if "%VisualStudio%" == "" (
    echo environment variable "VisualStudio" is not set
    exit /b 1
)
call "%VisualStudio%\VC\Auxiliary\Build\vcvars64.bat"

echo =============== clean outdated build files ===============
rd /S /Q "Release"
rd /S /Q "x64"
rd /S /Q "mutator"

echo ==================== generate mutator ====================
MSBuild.exe mutator.sln /t:mutator /p:Configuration=Release /p:Platform=x86
MSBuild.exe mutator.sln /t:mutator /p:Configuration=Release /p:Platform=x64

echo ==================== extract mutator =====================
echo --------build template for x86--------
"Release\mutator.exe"
echo --------build template for x64--------
"x64\Release\mutator.exe"

echo =================== clean build files ====================
rd /S /Q "Release"
rd /S /Q "x64"
rd /S /Q "mutator"

echo ==========================================================
echo              extract mutator successfully!
echo ==========================================================
pause
