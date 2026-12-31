@echo off
rem Abre la pagina local de Kuntur en Windows. La primera vez instala lo necesario en .venv
setlocal
cd /d "%~dp0"
if exist .venv\listo goto abrir
set "PY=python"
where py >nul 2>nul && set "PY=py -3"
%PY% -c "import sys; sys.exit(sys.version_info < (3, 11))"
if errorlevel 1 (
  echo Kuntur necesita Python 3.11 o superior: https://www.python.org/downloads/
  pause
  exit /b 1
)
echo Instalando Kuntur por primera vez...
%PY% -m venv .venv || goto fallo
.venv\Scripts\python -m pip install --quiet --disable-pip-version-check -e ".[web]" || goto fallo
echo listo> .venv\listo
:abrir
.venv\Scripts\kuntur --web %*
exit /b %errorlevel%
:fallo
echo No se pudo instalar. Revisa tu conexion a internet y vuelve a intentarlo.
pause
exit /b 1
