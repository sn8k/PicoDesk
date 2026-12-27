@echo off
setlocal
set "VERSION=1.0.0"
if "%~1"=="/?" goto aide
for %%A in (help /help -h --help /h) do if /i "%~1"=="%%A" goto aide
for %%A in (version /version -v --version) do if /i "%~1"=="%%A" goto version
cd /d "%~dp0"
set "REF=%~1"
if "%REF%"=="" set "REF=0087c5e156b8e89e753ce93bbc2d6c4a1cc39599"
set "PATH=%PATH%;%LOCALAPPDATA%\Programs\DockerDesktop\resources\bin"
docker build --progress plain --build-arg "REF=%REF%" --output firmware\sortie firmware || goto erreur
echo.
echo Termine : firmware\sortie\firmware.bin
exit /b 0

:erreur
echo La compilation a echoue : voir le message ci-dessus. Docker Desktop est-il ouvert ?
exit /b 1

:version
echo %~n0.bat %VERSION%
exit /b 0

:aide
echo. CreerFirmware.bat %VERSION%
echo.
echo. Utilite :
echo.   Compile le firmware Pico FIDO pour ESP32-S3 depuis le depot d'origine.
echo.   Resultat : firmware\sortie\firmware.bin. Rien n'est installe sur la cle.
echo.
echo. Syntaxe :
echo.   CreerFirmware.bat [REF ^| help ^| version]
echo.
echo. Commandes :
echo.   (aucune)      Compile Pico FIDO 8.4 (commit 0087c5e).
echo.   REF           Compile un autre code : commit, branche ou version du depot.
echo.   help          Affiche cette aide (aussi : /?, -h, --help).
echo.   version       Affiche la version de ce script (aussi : -v, --version).
echo.
echo. Exemples :
echo.   CreerFirmware.bat
echo.   CreerFirmware.bat v8.0
echo.   CreerFirmware.bat main
echo.
echo. Necessaire : Docker Desktop ouvert, Internet, et environ 5 Go la premiere fois.
echo. Depot : https://github.com/polhenarejos/pico-fido
exit /b 0
