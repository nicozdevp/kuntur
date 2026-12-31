"""Línea de comandos. Sin argumentos abre una consola interactiva."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from kuntur import __version__, config, salida
from kuntur.almacen import Almacen
from kuntur.clasificador import clasificar_todos, separar
from kuntur.fuentes import FUENTES
from kuntur.modelos import Indicador, Resultado
from kuntur.motor import Informe, investigar

LOGO = r"""
  ____                 ____
  \   `-._   (o>   _.-'   /     KUNTUR // OSINT & IOC INVESTIGATOR
   `-._    `-/ )-'    _.-'      v{version} para terminal · perfil {perfil}
       `--.__\_\__.--'
"""
AYUDA = """\
Escribe uno o varios indicadores separados por espacio o |
  IP, dominio, URL, email, hash, dirección Ethereum o @username

  fuentes             estado de cada fuente
  guardar ARCHIVO     exporta la última consulta (.json, .md o .html)
  perfil personal     cambia de perfil en esta sesión (work o personal)
  ayuda               muestra este texto
  salir               también Ctrl+D"""


def _argumentos() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="kuntur", description="Investiga indicadores de compromiso en fuentes OSINT, sin tocar el objetivo.",
        epilog="Ejemplo: kuntur 8.8.8.8 'hxxps://evil[.]com/a' @usuario -o informe.md")
    p.add_argument("indicadores", nargs="*", help="IP, dominio, URL, email, hash, 0x… o @username")
    p.add_argument("-f", "--archivo", metavar="RUTA", help="lee indicadores de un archivo, o de - (stdin)")
    p.add_argument("-o", "--salida", metavar="RUTA", help="guarda el informe en .json, .md o .html")
    p.add_argument("--json", action="store_true", help="escribe JSON en stdout, para usar con jq")
    p.add_argument("--perfil", choices=("work", "personal"), help="perfil de uso de esta consulta")
    p.add_argument("--solo", metavar="IDS", help="consulta solo estas fuentes, separadas por coma")
    p.add_argument("--sin-cache", action="store_true", help="ignora los resultados guardados")
    p.add_argument("--sin-defang", action="store_true", help="muestra los indicadores sin neutralizar")
    p.add_argument("--si", action="store_true", help="envía URLs con posibles secretos sin preguntar")
    p.add_argument("--fuentes", action="store_true", help="muestra el estado de cada fuente")
    p.add_argument("--configurar", action="store_true", help="crea el archivo de claves")
    p.add_argument("--borrar-cache", action="store_true", help="borra los resultados guardados")
    p.add_argument("--web", action="store_true", help="abre la página local en el navegador")
    p.add_argument("--puerto", type=int, default=8080, metavar="N", help="puerto de la página local (8080)")
    p.add_argument("--sin-navegador", action="store_true", help="con --web, no abre el navegador")
    p.add_argument("--version", action="version", version=f"kuntur {__version__}")
    return p


def _aviso(texto: str) -> None:
    print(salida.limpiar(texto), file=sys.stderr)


class Sesion:
    def __init__(self, args: argparse.Namespace, cfg: config.Config, almacen: Almacen):
        self.args, self.cfg, self.almacen = args, cfg, almacen
        self.color = "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb"
        self.pantalla = salida.Pantalla(self.color and sys.stdout.isatty(), not args.sin_defang)
        self.solo = self._solo(args.solo)
        self.informes: list[Informe] = []
        self.invalidos: list[tuple[str, str]] = []

    @staticmethod
    def _solo(texto: str | None) -> frozenset[str] | None:
        if texto is None:
            return None
        ids = frozenset(x.strip().lower() for x in texto.split(",") if x.strip())
        if malas := sorted(ids - set(FUENTES)):
            raise config.ErrorConfig(f"fuente desconocida: {', '.join(malas)}. Mira kuntur --fuentes")
        if not ids:
            raise config.ErrorConfig("--solo necesita al menos una fuente")
        return ids

    def _confirmar(self, ind: Indicador) -> bool:
        if not ind.sensible or self.args.si:
            return True
        pregunta = f"{self.pantalla.valor(ind)}: {ind.sensible}. ¿Enviarla a terceros? [s/N] "
        if not (sys.stdin.isatty() and sys.stderr.isatty()):
            return False
        print(pregunta, end="", file=sys.stderr, flush=True)
        return sys.stdin.readline().strip().lower() in ("s", "si", "sí")

    def _avance(self, ind: Indicador, r: Resultado, hechos: int, total: int) -> None:
        if sys.stderr.isatty():
            print(f"\r\033[K[{hechos}/{total}] {FUENTES[r.module].nombre}", end="", file=sys.stderr, flush=True)

    def consultar(self, entradas: list[str]) -> int:
        validos, self.invalidos = clasificar_todos(entradas, self.cfg.sufijos)
        confirmados = []
        for ind in validos:
            if self._confirmar(ind):
                confirmados.append(ind)
            else:
                self.invalidos.append((ind.valor, f"{ind.sensible}; usa --si para enviarla igual"))
        for entrada, motivo in self.invalidos:
            _aviso(f"Omitido {entrada}: {motivo}")
        self.informes = []
        interrumpido = False
        if confirmados:
            informes, interrumpido = investigar(
                confirmados, self.cfg, self.almacen, solo=self.solo,
                usar_cache=not self.args.sin_cache, avance=self._avance)
            self.informes = salida.ordenar(informes)
            if sys.stderr.isatty():
                print("\r\033[K", end="", file=sys.stderr, flush=True)
        if self.args.json:
            print(salida.a_json(self.informes, self.invalidos, self.cfg))
        else:
            for inf in self.informes:
                print(self.pantalla.informe(inf))
        return 130 if interrumpido else 0 if confirmados else 2

    def guardar(self, ruta: str) -> bool:
        if ruta.lower().endswith(".json"):
            texto = salida.a_json(self.informes, self.invalidos, self.cfg)
        elif ruta.lower().endswith(".md"):
            texto = salida.a_markdown(self.informes, self.cfg, self.pantalla)
        elif ruta.lower().endswith(".html"):
            texto = salida.a_html(self.informes, self.cfg, self.pantalla)
        else:
            _aviso("El informe debe terminar en .json, .md o .html")
            return False
        try:
            salida.escribir(ruta, texto)
        except OSError as e:
            _aviso(f"No se pudo guardar {ruta}: {e.strerror}")
            return False
        _aviso(f"Informe guardado en {ruta}")
        return True

    def consola(self) -> int:
        try:
            import readline  # noqa: F401  flechas e historial, solo en memoria
        except ImportError:
            pass
        print(self.pantalla.tinte(LOGO.format(version=__version__, perfil=self.cfg.perfil), salida.CELESTE))
        print("Cada consulta le revela el indicador a servicios externos. Escribe «ayuda» para ver las opciones.")
        while True:
            try:
                linea = input("\nkuntur> ").strip()
            except EOFError:
                print()
                return 0
            except KeyboardInterrupt:
                print()
                continue
            orden, _, resto = linea.partition(" ")
            resto = resto.strip()
            if not linea:
                continue
            if orden in ("salir", "exit", "quit"):
                return 0
            if orden in ("ayuda", "help", "?"):
                print(AYUDA)
            elif orden == "fuentes":
                print(self.pantalla.fuentes(self.cfg))
            elif orden == "perfil":
                if resto in ("work", "personal"):
                    self.cfg.perfil = resto
                    print(f"Perfil {resto} en esta sesión.")
                else:
                    print("Usa: perfil work, o perfil personal")
            elif orden == "guardar":
                if not self.informes:
                    print("Todavía no hay una consulta que guardar.")
                elif resto:
                    self.guardar(resto)
                else:
                    print("Usa: guardar informe.md")
            else:
                self.consultar(separar(linea))


def _web(args: argparse.Namespace) -> int:
    if args.indicadores or args.archivo:
        raise config.ErrorConfig("--web no recibe indicadores: escríbelos en la página")
    if not 1 <= args.puerto <= 65535:
        raise config.ErrorConfig("--puerto debe estar entre 1 y 65535")
    try:
        from kuntur.web.servidor import servir
    except ImportError:
        raise config.ErrorConfig(
            "esta instalación solo incluye la terminal. Agrega la página local con: ./install.sh --web") from None
    return servir(args.puerto, args.perfil, navegador=not args.sin_navegador)


def main(argv: list[str] | None = None) -> int:
    args = _argumentos().parse_args(argv)
    try:
        if args.configurar:
            ruta, creado = config.crear_plantilla()
            print(f"{'Creado' if creado else 'Ya existía'}: {ruta}\nÁbrelo con un editor y agrega tus claves.")
            return 0
        if args.web:
            return _web(args)
        if args.salida and not args.salida.lower().endswith((".json", ".md", ".html")):
            raise config.ErrorConfig("el informe debe terminar en .json, .md o .html")
        cfg = config.cargar(args.perfil)
        for aviso in cfg.avisos:
            _aviso(aviso)
        almacen = Almacen(config.ruta_cache())
        sesion = Sesion(args, cfg, almacen)
        if args.borrar_cache:
            print(f"Resultados borrados: {almacen.borrar_cache()}")
            return 0
        if args.fuentes:
            print(sesion.pantalla.fuentes(cfg))
            return 0
        entradas = [x for i in args.indicadores for x in separar(i)]
        if args.archivo:
            texto = (sys.stdin.read() if args.archivo == "-"
                     else Path(args.archivo).read_text(encoding="utf-8-sig"))
            entradas += separar(texto)
        if not entradas and not args.archivo and sys.stdin.isatty():
            return sesion.consola()
        if not entradas:
            _argumentos().print_usage(sys.stderr)
            return 2
        codigo = sesion.consultar(entradas)
        if args.salida and sesion.informes and not sesion.guardar(args.salida):
            return 1
        return codigo
    except config.ErrorConfig as e:
        _aviso(f"kuntur: {e}")
        return 2
    except UnicodeDecodeError:
        _aviso("kuntur: el archivo no está en UTF-8")
        return 1
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 1
    except OSError as e:
        _aviso(f"kuntur: {e.strerror}: {e.filename}" if e.filename else f"kuntur: {e}")
        return 1
    except KeyboardInterrupt:
        return 130
