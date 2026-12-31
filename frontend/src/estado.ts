import { QueryClient } from "@tanstack/react-query";
import { create } from "zustand";
import { api, ErrorApi, obtenerSesion, type Sensible } from "./api";
import type { Escaneo, Evento, Indicador, Observable } from "./tipos";

export const consultas = new QueryClient({
  defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
});

export type Panel = { tipo: "ajustes" | "historial" | "buscar" } | { tipo: "modulo"; id: string };

interface Estado {
  texto: string;
  /** El texto que produjo el escaneo en pantalla. */
  textoEscaneado: string | null;
  escaneo: Escaneo | null;
  elegido: string | null;
  defang: boolean;
  panel: Panel | null;
  lateral: boolean;
  corriendo: boolean;
  estimado: number | null;
  /** Consultas en curso, como `tipo|valor|módulo`. */
  enCurso: ReadonlySet<string>;
  /** Registros ocultos con «Clear». */
  logsDesde: number;
  sensibles: Sensible[] | null;
  aviso: string | null;
}

export const useEstado = create<Estado>(() => ({
  texto: "",
  textoEscaneado: null,
  escaneo: null,
  elegido: null,
  defang: true,
  panel: null,
  lateral: false,
  corriendo: false,
  estimado: null,
  enCurso: new Set(),
  logsDesde: 0,
  sensibles: null,
  aviso: null,
}));

const { setState: poner, getState: ver } = useEstado;

export const clave = (o: Pick<Indicador, "type" | "value">) => `${o.type}|${o.value}`;

export function avisar(e: unknown): void {
  poner({ aviso: e instanceof Error ? e.message : String(e) });
}

/** El de mayor riesgo; los que no tienen puntaje van al final. */
export function mayorRiesgo(observables: Observable[]): string | null {
  const [primero] = [...observables].sort((a, b) => (b.score ?? -1) - (a.score ?? -1));
  return primero ? clave(primero) : null;
}

export function aplicar(escaneo: Escaneo, enCurso: ReadonlySet<string>, e: Evento): [Escaneo, ReadonlySet<string>] {
  if (e.seq <= escaneo.seq) return [escaneo, enCurso];
  const s: Escaneo = { ...escaneo, seq: e.seq };
  const cambiar = (ref: [string, string], f: (o: Observable) => Observable) => {
    s.observables = s.observables.map((o) => (o.type === ref[0] && o.value === ref[1] ? f(o) : o));
  };
  const curso = new Set(enCurso);
  switch (e.type) {
    case "log":
      s.logs = [...s.logs, e.line];
      break;
    case "module_started":
      curso.add(`${e.observable.join("|")}|${e.module}`);
      break;
    case "module_result":
    case "module_error":
    case "module_skipped":
      curso.delete(`${e.observable.join("|")}|${e.result.module}`);
      cambiar(e.observable, (o) => ({
        ...o,
        modules: [...o.modules.filter((m) => m.module !== e.result.module), e.result],
      }));
      break;
    case "score_updated":
      cambiar(e.observable, (o) => ({ ...o, ...e.overview }));
      break;
    case "scan_completed":
    case "scan_cancelled":
      s.status = e.status;
      s.finished_at = e.ts;
      curso.clear();
      break;
  }
  return [s, curso];
}

let enchufe: WebSocket | null = null;
/** Cambia con cada escaneo que se abre: lo que llegue de uno anterior se descarta. */
let turno = 0;

function soltar(): number {
  enchufe?.close();
  enchufe = null;
  return ++turno;
}

function terminar(): void {
  poner({ corriendo: false, enCurso: new Set() });
  void consultas.invalidateQueries({ queryKey: ["modulos"] });
  void consultas.invalidateQueries({ queryKey: ["historial"] });
  void consultas.invalidateQueries({ queryKey: ["cache"] });
}

function seguir(id: string, mio: number, espera = 500): void {
  const ws = new WebSocket(`ws://${location.host}/ws/scan/${id}?since=${ver().escaneo?.seq ?? 0}`);
  enchufe = ws;
  let pausa = espera;
  ws.onmessage = (m) => {
    const { escaneo, enCurso } = ver();
    if (mio !== turno || !escaneo) return;
    pausa = 500;
    const evento = JSON.parse(m.data as string) as Evento;
    const [nuevo, curso] = aplicar(escaneo, enCurso, evento);
    poner({ escaneo: nuevo, enCurso: curso });
    if (nuevo.status !== "running") {
      // Mientras corre no se cambia la selección: movería la pantalla de quien está leyendo.
      if (!ver().elegido) poner({ elegido: mayorRiesgo(nuevo.observables) });
      terminar();
    }
  };
  ws.onclose = () => {
    if (mio !== turno || ver().escaneo?.status !== "running") return;
    setTimeout(async () => {
      if (mio !== turno) return;
      try {
        const actual = await api<Escaneo>(`/scans/${id}`);
        if (mio !== turno) return;
        poner({ escaneo: actual, enCurso: new Set(actual.in_progress.map((x) => x.join("|"))) });
        if (actual.status === "running") seguir(id, mio, Math.min(pausa * 2, 10_000));
        else terminar();
      } catch (e) {
        if (mio !== turno) return;
        if (e instanceof ErrorApi && e.codigo === "offline") {
          avisar(e);
          reconectar(id, mio, Math.min(pausa * 2, 10_000));
        } else {
          // Kuntur se reinició a mitad del escaneo: no quedó guardado.
          const { escaneo } = ver();
          if (escaneo) poner({ escaneo: { ...escaneo, status: "failed" } });
          avisar("El escaneo se perdió porque Kuntur se reinició.");
          terminar();
        }
      }
    }, pausa);
  };
}

function reconectar(id: string, mio: number, pausa: number): void {
  setTimeout(async () => {
    if (mio !== turno) return;
    try {
      await api("/health");
      if (mio === turno) {
        poner({ aviso: null });
        seguir(id, mio);
      }
    } catch {
      reconectar(id, mio, Math.min(pausa * 2, 10_000));
    }
  }, pausa);
}

/** Texto que el clasificador vuelve a leer igual. */
export function comoEntrada(o: Indicador): string {
  return o.type === "username" ? `@${o.value}` : o.value_defanged;
}

export async function abrir(id: string, texto?: string): Promise<void> {
  const mio = soltar();
  try {
    const escaneo = await api<Escaneo>(`/scans/${id}`);
    if (mio !== turno) return;
    const corriendo = escaneo.status === "running";
    const entrada = texto ?? escaneo.observables.map(comoEntrada).join(" | ");
    poner({
      escaneo,
      corriendo,
      texto: texto === undefined ? entrada : ver().texto,
      textoEscaneado: entrada,
      elegido: corriendo ? null : mayorRiesgo(escaneo.observables),
      enCurso: new Set(escaneo.in_progress.map((x) => x.join("|"))),
      logsDesde: 0,
      panel: null,
    });
    if (corriendo) seguir(id, mio);
  } catch (e) {
    avisar(e);
    poner({ corriendo: false });
  }
}

export async function escanear(confirmado = false): Promise<void> {
  const { texto, corriendo } = ver();
  if (corriendo || !texto.trim()) return;
  poner({ corriendo: true, aviso: null, sensibles: null, estimado: null });
  try {
    const r = await api<{ scan_id: string; estimated_seconds: number }>("/scans", "POST", {
      text: texto,
      confirm_sensitive: confirmado,
    });
    poner({ estimado: r.estimated_seconds });
    await abrir(r.scan_id, texto);
  } catch (e) {
    poner({ corriendo: false });
    if (e instanceof ErrorApi && e.codigo === "sensitive") poner({ sensibles: e.extra.items ?? [] });
    else avisar(e);
    if (e instanceof ErrorApi && e.extra.scan_id) await abrir(e.extra.scan_id);
  }
}

export async function cancelar(): Promise<void> {
  const { escaneo } = ver();
  if (escaneo) await api(`/scans/${escaneo.id}/cancel`, "POST").catch(avisar);
}

export async function repetir(modulo: string, o: Observable): Promise<void> {
  const { escaneo, corriendo, textoEscaneado } = ver();
  if (!escaneo || corriendo) return;
  poner({ corriendo: true, aviso: null, estimado: null });
  try {
    await api(`/scans/${escaneo.id}/modules/${modulo}/retry`, "POST", { type: o.type, value: o.value });
    const { panel, texto } = ver();
    await abrir(escaneo.id, textoEscaneado ?? texto);
    poner({ elegido: clave(o), panel });
  } catch (e) {
    poner({ corriendo: false });
    avisar(e);
  }
}

export async function iniciar(): Promise<void> {
  try {
    const { active_scan } = await obtenerSesion();
    if (active_scan) await abrir(active_scan);
  } catch (e) {
    avisar(e);
  }
}
