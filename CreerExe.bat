@echo off
setlocal
set "VERSION=1.0.0"
if "%~1"=="/?" goto aide
for %%A in (help /help -h --help /h) do if /i "%~1"=="%%A" goto aide
for %%A in (version /version -v --version) do if /i "%~1"=="%%A" goto version
if not "%~1"=="" if /i not "%~1"=="/auto" goto inconnu
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (
  echo Preparation de Python...
  py -3 -m venv .venv || (echo Python 3.11 ou plus recent est necessaire. & goto erreur)
)
.venv\Scripts\python build_exe.py || goto erreur
if /i not "%~1"=="/auto" pause
exit /b 0

:inconnu
echo Option inconnue : %1
echo Tapez "%~n0.bat help" pour la liste des commandes.
exit /b 2

:erreur
echo.
echo La fabrication a echoue : voir le message ci-dessus.
if /i not "%~1"=="/auto" pause
exit /b 1

:version
echo %~n0.bat %VERSION%
exit /b 0

:aide
echo. CreerExe.bat %VERSION%
echo.
echo. Utilite :
echo.   Fabrique dist\PicoDesk.exe, un programme autonome qui n'a pas besoin de Python,
echo.   puis verifie qu'il demarre. Duree : une a trois minutes.
echo.
echo. Syntaxe :
echo.   CreerExe.bat [/auto ^| help ^| version]
echo.
echo. Commandes :
echo.   (aucune)      Fabrique l'exe, puis attend une touche.
echo.   /auto         Fabrique l'exe sans attendre de touche a la fin.
echo.   help          Affiche cette aide (aussi : /?, -h, --help).
echo.   version       Affiche la version de ce script (aussi : -v, --version).
echo.
echo. Necessaire : Python 3.11 ou plus recent, et Internet. Quittez d'abord PicoDesk.exe
echo.   (icone pres de l'horloge, clic droit, Quitter).
exit /b 0
