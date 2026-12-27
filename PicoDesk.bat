@echo off
setlocal
set "VERSION=1.0.0"
if "%~1"=="/?" goto aide
for %%A in (help /help -h --help /h) do if /i "%~1"=="%%A" goto aide
for %%A in (version /version -v --version) do if /i "%~1"=="%%A" goto version
if not "%~1"=="" goto inconnu
cd /d "%~dp0"
if not exist .venv\Scripts\pythonw.exe (
  echo Premiere ouverture : installation des composants...
  py -3 -m venv .venv || goto erreur
  .venv\Scripts\python -m pip install -q -e . || goto erreur
)
start "" .venv\Scripts\pythonw.exe -m picodesk
exit /b 0

:inconnu
echo Option inconnue : %1
echo Tapez "%~n0.bat help" pour la liste des commandes.
exit /b 2

:erreur
echo L installation a echoue. Python 3.11 ou plus recent est necessaire.
pause
exit /b 1

:version
echo %~n0.bat %VERSION%
exit /b 0

:aide
echo. PicoDesk.bat %VERSION%
echo.
echo. Utilite :
echo.   Ouvre PicoDesk depuis son code source, sans passer par l'exe.
echo.   La premiere fois, installe les composants dans le dossier .venv.
echo.
echo. Syntaxe :
echo.   PicoDesk.bat [help ^| version]
echo.
echo. Commandes :
echo.   (aucune)      Ouvre PicoDesk.
echo.   help          Affiche cette aide (aussi : /?, -h, --help).
echo.   version       Affiche la version de ce script (aussi : -v, --version).
echo.
echo. Necessaire : Python 3.11 ou plus recent, et Internet la premiere fois.
exit /b 0
