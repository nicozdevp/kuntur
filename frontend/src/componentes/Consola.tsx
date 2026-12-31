import { useEffect, useRef } from "react";
import { avisar, useEstado } from "../estado";
import type { Linea } from "../tipos";
import { hora, neutralizar } from "../vista";

const COLORES = { INFO: "text-acento-claro", OK: "text-exito", WARN: "text-aviso", ERROR: "text-critico-claro" };
const NADA: Linea[] = [];

export function Consola() {
  const logs = useEstado((s) => s.escaneo?.logs ?? NADA);
  const desde = useEstado((s) => s.logsDesde);
  const defang = useEstado((s) => s.defang);
  const observables = useEstado((s) => s.escaneo?.observables);
  const caja = useRef<HTMLDivElement>(null);
  const visibles = logs.slice(desde);
  const texto = (l: Linea) => (observables ?? []).reduce((t, o) => neutralizar(t, o, defang), l.text);

  useEffect(() => {
    const c = caja.current;
    // Solo baja si la persona ya estaba al final.
    if (c && c.scrollHeight - c.scrollTop - c.clientHeight < 80) c.scrollTop = c.scrollHeight;
  }, [logs]);

  return (
    <section className="card flex flex-col gap-3" aria-label="LIVE RECON CONSOLE LOGS">
      <div className="flex items-center gap-2">
        <h2 className="titulo flex-1">LIVE RECON CONSOLE LOGS</h2>
        <button
          type="button"
          className="boton"
          disabled={!visibles.length}
          onClick={() =>
            navigator.clipboard
              .writeText(visibles.map((l) => `${hora(l.ts)} ${l.level} ${texto(l)}`).join("\n"))
              .catch(() => avisar("El navegador no permitió copiar."))
          }
        >
          Copy
        </button>
        <button
          type="button"
          className="boton"
          title="Ctrl+Shift+L"
          disabled={!visibles.length}
          onClick={() => useEstado.setState({ logsDesde: logs.length })}
        >
          Clear
        </button>
      </div>
      <div
        ref={caja}
        role="log"
        tabIndex={0}
        aria-label="Registro"
        className="h-[380px] overflow-auto rounded-md border border-borde bg-consola p-3 font-mono text-xs leading-5"
      >
        {visibles.map((l, i) => (
          <p key={desde + i} className="wrap-anywhere">
            <span className="text-tenue">{hora(l.ts)}</span> <b className={COLORES[l.level]}>{l.level}</b> {texto(l)}
          </p>
        ))}
      </div>
    </section>
  );
}
