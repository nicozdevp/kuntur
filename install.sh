#!/bin/sh
# Instala Kuntur como un solo archivo ejecutable. No usa pip ni permisos de root.
# Uso: ./install.sh            instala en ~/.local/bin
#      PREFIX=/opt/kuntur ./install.sh
set -eu

PYTHON=${PYTHON:-python3}
DESTINO=${PREFIX:-$HOME/.local}/bin
ORIGEN=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)

if ! "$PYTHON" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
    echo "Kuntur necesita Python 3.11 o superior." >&2
    exit 1
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/app/kuntur/data" "$DESTINO"
cp "$ORIGEN"/kuntur/*.py "$TMP/app/kuntur/"
cp "$ORIGEN/kuntur/data/tlds.txt" "$TMP/app/kuntur/data/"
printf 'import sys\nfrom kuntur.cli import main\nsys.exit(main())\n' > "$TMP/app/__main__.py"
"$PYTHON" -m zipapp "$TMP/app" -c -p "/usr/bin/env $(basename "$PYTHON")" -o "$TMP/kuntur"
chmod 755 "$TMP/kuntur"
mv "$TMP/kuntur" "$DESTINO/kuntur"

echo "Instalado en $DESTINO/kuntur"
case ":$PATH:" in
    *":$DESTINO:"*) echo "Ábrelo con: kuntur" ;;
    *) echo "Agrega $DESTINO a tu PATH, o ábrelo con: $DESTINO/kuntur" ;;
esac
