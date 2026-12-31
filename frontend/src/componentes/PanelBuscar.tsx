import { useState } from "react";
import { useHistorial, useModulos } from "../api";
import { abrir, useEstado } from "../estado";
import { fecha } from "../vista";
import { Panel } from "./Panel";

export function PanelBuscar() {
  const [q, poner] = useState("");
  const { data: modulos = [] } = useModulos();
  const { data: escaneos = [] } = useHistorial();
  const { defang, corriendo } = useEstado();
  // Se busca igual con el indicador neutralizado o sin neutralizar.
  const plano = (t: string) => t.toLowerCase().replace(/[[\]]/g, "").replace(/^hxxp/, "http");
  const busca = plano(q.trim());
  const opciones = [
    { id: "ajustes", texto: "SETTINGS", nota: "panel", ir: () => useEstado.setState({ panel: { tipo: "ajustes" } }) },
    { id: "historial", texto: "HISTORY", nota: "panel", ir: () => useEstado.setState({ panel: { tipo: "historial" } }) },
    ...modulos.map((m) => ({
      id: m.id,
      texto: m.name,
      nota: "fuente",
      ir: () => useEstado.setState({ panel: { tipo: "modulo", id: m.id } }),
    })),
    ...(corriendo ? [] : escaneos).map((s) => ({
      id: s.id,
      texto: s.observables.map((o) => (defang ? o.value_defanged : o.value)).join(" | "),
      nota: fecha(s.created_at),
      ir: () => void abrir(s.id),
    })),
  ].filter((o) => plano(o.texto).includes(busca));
  return (
    <Panel titulo="Quick search">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          opciones[0]?.ir();
        }}
      >
        <input
          type="search"
          className="campo"
          aria-label="Buscar fuentes, escaneos y paneles"
          placeholder="Fuente, indicador anterior o panel. Enter abre el primero"
          data-foco
          value={q}
          onChange={(e) => poner(e.target.value)}
        />
      </form>
      <ul className="flex flex-col gap-1">
        {opciones.slice(0, 30).map((o) => (
          <li key={o.id}>
            <button type="button" className="flex w-full justify-between gap-3 rounded px-2 py-1.5 text-left hover:bg-sub" onClick={o.ir}>
              <span className="truncate">{o.texto}</span>
              <span className="shrink-0 text-xs text-tenue">{o.nota}</span>
            </button>
          </li>
        ))}
        {!opciones.length && <li className="text-tenue">Sin resultados.</li>}
      </ul>
    </Panel>
  );
}
