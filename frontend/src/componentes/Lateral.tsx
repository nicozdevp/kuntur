import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { api, useCache, useModulos } from "../api";
import { avisar, consultas, useEstado } from "../estado";
import type { Modulo } from "../tipos";
import { Insignia } from "./Insignia";

const GUARDADO = "kuntur.grupos";

function leerCerrados(): string[] {
  try {
    const v: unknown = JSON.parse(localStorage.getItem(GUARDADO) ?? "[]");
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

export function Lateral() {
  const abierta = useEstado((s) => s.lateral);
  const { data: modulos = [] } = useModulos();
  const cache = useCache().data;
  const [filtro, filtrar] = useState("");
  const [cerrados, cerrar] = useState(leerCerrados);
  const todos = useMutation({
    mutationFn: (enabled: boolean) => api<Modulo[]>("/modules", "PATCH", { enabled }),
    onSuccess: (d) => consultas.setQueryData(["modulos"], d),
    onError: avisar,
  });
  const vaciar = useMutation({
    mutationFn: () => api("/cache", "DELETE"),
    onSuccess: () => consultas.invalidateQueries({ queryKey: ["cache"] }),
    onError: avisar,
  });
  const visibles = modulos.filter((m) => m.name.toLowerCase().includes(filtro.trim().toLowerCase()));
  const grupos = [...new Set(visibles.map((m) => m.group))];

  function alternar(grupo: string) {
    const nuevos = cerrados.includes(grupo) ? cerrados.filter((g) => g !== grupo) : [...cerrados, grupo];
    localStorage.setItem(GUARDADO, JSON.stringify(nuevos));
    cerrar(nuevos);
  }

  return (
    <aside
      aria-label="API MODULES"
      className={`${abierta ? "flex" : "hidden"} w-[260px] shrink-0 flex-col gap-4 border-r border-borde bg-lateral p-3.5 ancho:flex`}
    >
      <h2 className="titulo">API MODULES</h2>
      <label className="text-xs text-tenue">
        Filter by name
        <input type="search" className="campo mt-1" value={filtro} onChange={(e) => filtrar(e.target.value)} />
      </label>
      <div className="flex gap-2">
        <button type="button" className="boton flex-1 px-1" disabled={todos.isPending} onClick={() => todos.mutate(true)}>
          Enable all
        </button>
        <button type="button" className="boton flex-1 px-1" disabled={todos.isPending} onClick={() => todos.mutate(false)}>
          Disable all
        </button>
      </div>
      <nav aria-label="Fuentes" className="flex flex-1 flex-col gap-3">
        {grupos.map((grupo) => {
          const suyos = visibles.filter((m) => m.group === grupo);
          const visible = filtro.trim() !== "" || !cerrados.includes(grupo);
          return (
            <section key={grupo}>
              <button
                type="button"
                aria-expanded={visible}
                onClick={() => alternar(grupo)}
                className="flex w-full justify-between border-b border-borde py-1.5 text-xs font-semibold text-tenue"
              >
                <span>{grupo}</span>
                <span>{suyos.length}</span>
              </button>
              {visible &&
                suyos.map((m) => (
                  <button
                    key={m.id}
                    type="button"
                    title={m.detail || undefined}
                    onClick={() => useEstado.setState({ panel: { tipo: "modulo", id: m.id } })}
                    className="flex w-full items-center justify-between gap-2 rounded px-2 py-1 text-left text-[13px] hover:bg-sub"
                  >
                    <span className="truncate">{m.name}</span>
                    <Insignia texto={m.badge} />
                  </button>
                ))}
            </section>
          );
        })}
      </nav>
      <div className="sticky bottom-0 -mx-3.5 -mb-3.5 flex items-center justify-between gap-2 border-t border-borde bg-lateral p-3.5">
        <span className="font-mono text-xs text-tenue">SQLite Cache: {cache?.entries ?? "…"} entries</span>
        <button
          type="button"
          className="boton"
          aria-label="Clear cache"
          disabled={!cache?.entries || vaciar.isPending}
          onClick={() => vaciar.mutate()}
        >
          Clear
        </button>
      </div>
    </aside>
  );
}
