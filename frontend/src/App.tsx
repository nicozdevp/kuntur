import { X } from "lucide-react";
import { useEffect, useState } from "react";
import { useAjustes } from "./api";
import { Cabecera } from "./componentes/Cabecera";
import { Consola } from "./componentes/Consola";
import { DetalleModulo } from "./componentes/DetalleModulo";
import { Grafo } from "./componentes/Grafo";
import { Lateral } from "./componentes/Lateral";
import { PanelAjustes } from "./componentes/PanelAjustes";
import { PanelBuscar } from "./componentes/PanelBuscar";
import { PanelHistorial } from "./componentes/PanelHistorial";
import { Busqueda } from "./componentes/Busqueda";
import { Reputacion } from "./componentes/Reputacion";
import { Resumen } from "./componentes/Resumen";
import { Sherlock } from "./componentes/Sherlock";
import { cancelar, clave, escanear, useEstado } from "./estado";

function Bienvenida() {
  const { data } = useAjustes();
  const [cerrada, cerrar] = useState(() => localStorage.getItem("kuntur.bienvenida") === "no");
  if (cerrada || !data || data.keys.some((k) => k.configured)) return null;
  return (
    <div className="card flex flex-wrap items-center gap-3 border-aviso-borde bg-aviso-fondo">
      <p className="min-w-60 flex-1">
        <b>Configura tus API keys gratuitas.</b> Sin ellas, muchas consultas quedarán en INSUFFICIENT DATA. Recuerda
        que cada consulta le revela el indicador a servicios externos.
      </p>
      <button type="button" className="boton" onClick={() => useEstado.setState({ panel: { tipo: "ajustes" } })}>
        Abrir SETTINGS
      </button>
      <button
        type="button"
        className="boton"
        onClick={() => {
          localStorage.setItem("kuntur.bienvenida", "no");
          cerrar(true);
        }}
      >
        Entendido
      </button>
    </div>
  );
}

function Aviso() {
  const aviso = useEstado((s) => s.aviso);
  return (
    <div role="alert" className="fixed bottom-4 left-1/2 z-50 w-max max-w-[90vw] -translate-x-1/2">
      {aviso && (
        <div className="flex items-center gap-3 rounded-md border border-critico-borde bg-critico-fondo px-4 py-3">
          <span>{aviso}</span>
          <button type="button" aria-label="Cerrar aviso" onClick={() => useEstado.setState({ aviso: null })}>
            <X size={16} />
          </button>
        </div>
      )}
    </div>
  );
}

function atajos(e: KeyboardEvent) {
  if (!e.ctrlKey && !e.metaKey) return;
  const tecla = e.key.toLowerCase();
  if (tecla === "k") useEstado.setState({ panel: { tipo: "buscar" } });
  else if (tecla === "enter" && !useEstado.getState().panel) void escanear();
  else if (tecla === "l" && e.shiftKey) {
    useEstado.setState((s) => ({ logsDesde: s.escaneo?.logs.length ?? 0 }));
  } else return;
  e.preventDefault();
}

export function App() {
  const { escaneo, elegido, panel, corriendo } = useEstado();
  const actual = escaneo?.observables.find((o) => clave(o) === elegido) ?? escaneo?.observables[0] ?? null;
  const conUsername = escaneo?.observables.some((o) => o.type === "username") ?? false;

  useEffect(() => {
    addEventListener("keydown", atajos);
    return () => removeEventListener("keydown", atajos);
  }, []);

  return (
    <div className="flex min-h-screen flex-col">
      <Cabecera />
      <div className="flex flex-1">
        <Lateral />
        <main className="flex min-w-0 flex-1 flex-col gap-3.5 p-4">
          <Bienvenida />
          <Busqueda onCancelar={() => void cancelar()} corriendo={corriendo} />
          <Resumen key={actual && escaneo ? escaneo.id + clave(actual) : ""} actual={actual} />
          <div
            className={`grid grid-cols-1 gap-3.5 ${conUsername ? "ancho:grid-cols-[2fr_3fr]" : "ancho:grid-cols-[1fr_4fr]"}`}
          >
            <Sherlock actual={actual} />
            <Reputacion actual={actual} />
          </div>
          <div className="grid grid-cols-1 gap-3.5 ancho:grid-cols-[2fr_3fr]">
            <Consola />
            <Grafo actual={actual} />
          </div>
        </main>
      </div>
      {panel?.tipo === "ajustes" && <PanelAjustes />}
      {panel?.tipo === "historial" && <PanelHistorial />}
      {panel?.tipo === "buscar" && <PanelBuscar />}
      {panel?.tipo === "modulo" && <DetalleModulo key={panel.id} id={panel.id} actual={actual} />}
      <Aviso />
    </div>
  );
}
