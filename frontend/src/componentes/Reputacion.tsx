import { useModulos } from "../api";
import { clave, useEstado } from "../estado";
import type { Observable, Resultado } from "../tipos";
import { COLOR_VEREDICTO, esFallo, neutralizar, omitida, titular } from "../vista";

const ORDEN = ["malicious", "suspicious", "clean", "unknown", "context"];
const rango = (r: Resultado) => (r.status === "ok" ? ORDEN.indexOf(r.verdict) : 9);

export function Reputacion({ actual: o }: { actual: Observable | null }) {
  const { data: modulos = [] } = useModulos();
  const { enCurso, defang, corriendo } = useEstado();
  const nombre = (id: string) => modulos.find((m) => m.id === id)?.name ?? id;
  const abrir = (id: string) => useEstado.setState({ panel: { tipo: "modulo", id } });
  const prefijo = o ? `${clave(o)}|` : "";
  const pendientes = [...enCurso].filter((x) => o && x.startsWith(prefijo)).map((x) => x.slice(prefijo.length));
  const todos = (o?.modules ?? []).filter((r) => r.module !== "sherlock" && !pendientes.includes(r.module));
  // Una lista vacía sí se muestra: la fuente respondió, pero no opina.
  const consultadas = todos
    .filter((r) => !omitida(r) || r.error_code === "empty_dataset")
    .sort((a, b) => rango(a) - rango(b));
  const omitidas = todos.filter((r) => !consultadas.includes(r));

  return (
    <section className="card flex flex-col gap-3" aria-label="MULTI-API THREAT REPUTATION">
      <div className="flex justify-between gap-3">
        <h2 className="titulo">MULTI-API THREAT REPUTATION</h2>
        {consultadas.length > 0 && <span className="text-xs text-tenue">Elige una fuente para ver su detalle</span>}
      </div>
      {!o && <p className="text-xs text-tenue">Aquí aparece la respuesta de cada fuente.</p>}
      <div className="grid grid-cols-[repeat(auto-fill,minmax(190px,1fr))] gap-2.5">
        {consultadas.map((r) => {
          const estado = r.status === "ok" ? r.verdict : r.error_code === "empty_dataset" ? "no data" : r.status.replace("_", " ");
          return (
            <button
              key={r.module}
              type="button"
              onClick={() => abrir(r.module)}
              className="flex min-h-28 flex-col gap-1.5 rounded-md border border-borde bg-sub p-3 text-left hover:border-borde2"
            >
              <span className="flex w-full justify-between gap-2">
                <b className="text-[13px] font-semibold">{nombre(r.module)}</b>
                <span
                  className={`font-mono text-[11px] uppercase ${esFallo(r) ? "text-critico-claro" : r.status === "ok" ? (COLOR_VEREDICTO[r.verdict] ?? "text-tenue") : "text-tenue"}`}
                >
                  {estado}
                </span>
              </span>
              <span className="font-mono text-lg font-bold wrap-anywhere">{titular(r)}</span>
              <span className="line-clamp-3 text-xs text-tenue wrap-anywhere">
                {neutralizar(r.summary, o, defang)}
                {r.from_cache && " (caché)"}
              </span>
            </button>
          );
        })}
        {pendientes
          .filter((id) => id !== "sherlock")
          .map((id) => (
            <div key={id} className="min-h-28 animate-pulse rounded-md border border-borde bg-sub p-3">
              <b className="text-[13px] font-semibold">{nombre(id)}</b>
              <p className="mt-2 text-xs text-tenue">Consultando…</p>
            </div>
          ))}
      </div>
      {o && !corriendo && consultadas.length === 0 && (
        <div className="rounded-md border border-borde bg-sub p-4">
          <p className="font-mono text-lg font-bold">NO DATA</p>
          <p className="my-2 text-xs text-tenue">Ninguna fuente pudo consultarse. Revisa las claves y el perfil.</p>
          <button type="button" className="boton" onClick={() => useEstado.setState({ panel: { tipo: "ajustes" } })}>
            Abrir SETTINGS
          </button>
        </div>
      )}
      {omitidas.length > 0 && (
        <details>
          <summary className="text-xs text-tenue">No consultadas ({omitidas.length})</summary>
          <ul className="mt-2 grid gap-1 text-xs">
            {omitidas.map((r) => (
              <li key={r.module}>
                <button type="button" className="text-left hover:underline" onClick={() => abrir(r.module)}>
                  <b className="font-medium">{nombre(r.module)}</b>: <span className="text-tenue">{r.summary}</span>
                </button>
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
