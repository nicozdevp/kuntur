#!/bin/sh
# Instala Kuntur para tu usuario, sin permisos de root.
#   ./install.sh          solo la terminal: un archivo, sin dependencias
#   ./install.sh --web    la terminal y la página local
#   PREFIX=/opt/kuntur ./install.sh
set -eu

PYTHON=${PYTHON:-python3}
DESTINO=${PREFIX:-$HOME/.local}/bin
ORIGEN=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
WEB=no
case "${1:-}" in
    "") ;;
    --web) WEB=si ;;
    *) echo "Uso: ./install.sh [--web]" >&2; exit 2 ;;
esac

if ! "$PYTHON" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
    echo "Kuntur necesita Python 3.11 o superior." >&2
    exit 1
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$DESTINO"

if [ "$WEB" = si ]; then
    ENTORNO=${PREFIX:-$HOME/.local}/share/kuntur/venv
    if ! "$PYTHON" -c 'import ensurepip, venv' 2>/dev/null; then
        echo "Falta el módulo venv. En Ubuntu o Debian: sudo apt install python3-venv" >&2
        exit 1
    fi
    # Se instala desde una copia: así no quedan archivos de compilación en el repositorio.
    mkdir "$TMP/src"
    cp -R "$ORIGEN/kuntur" "$ORIGEN/pyproject.toml" "$ORIGEN/README.md" "$ORIGEN/LICENSE" "$TMP/src/"
    "$PYTHON" -m venv --clear "$ENTORNO"
    "$ENTORNO/bin/python" -m pip install --quiet --disable-pip-version-check "$TMP/src[web]"
    ln -sf "$ENTORNO/bin/kuntur" "$DESTINO/kuntur"
else
    mkdir -p "$TMP/app/kuntur/data"
    cp "$ORIGEN"/kuntur/*.py "$TMP/app/kuntur/"
    cp "$ORIGEN/kuntur/data/tlds.txt" "$TMP/app/kuntur/data/"
    printf 'import sys\nfrom kuntur.cli import main\nsys.exit(main())\n' > "$TMP/app/__main__.py"
    "$PYTHON" -m zipapp "$TMP/app" -c -p "/usr/bin/env $(basename "$PYTHON")" -o "$TMP/kuntur"
    chmod 755 "$TMP/kuntur"
    mv -f "$TMP/kuntur" "$DESTINO/kuntur"
fi

echo "Instalado en $DESTINO/kuntur"
case ":$PATH:" in
    *":$DESTINO:"*) ORDEN=kuntur ;;
    *) ORDEN=$DESTINO/kuntur; echo "Agrega $DESTINO a tu PATH para escribir solo «kuntur»." ;;
esac
echo "Terminal:      $ORDEN"
if [ "$WEB" = si ]; then
    echo "Página local:  $ORDEN --web"
else
    echo "Para agregar la página local: ./install.sh --web"
fi
