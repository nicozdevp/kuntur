import { useQuery } from "@tanstack/react-query";
import type { Ajustes, EscaneoBreve, Modulo } from "./tipos";

export interface Sensible {
  value: string;
  value_defanged: string;
  reason: string;
}

export class ErrorApi extends Error {
  constructor(
    readonly codigo: string,
    mensaje: string,
    readonly extra: { scan_id?: string; items?: Sensible[] } = {},
  ) {
    super(mensaje);
  }
}

interface Sesion {
  csrf: string;
  version: string;
  port: number;
  active_scan: string | null;
}

let sesion: Promise<Sesion> | null = null;

async function leer<T>(r: Response): Promise<T> {
  const cuerpo = await r.json().catch(() => null);
  if (r.ok) return cuerpo as T;
  const { code = "http", message = `El servidor respondió ${r.status}`, ...extra } = cuerpo?.error ?? {};
  throw new ErrorApi(code, message, extra);
}

async function enviar(ruta: string, opciones?: RequestInit): Promise<Response> {
  try {
    return await fetch(`/api${ruta}`, opciones);
  } catch {
    throw new ErrorApi("offline", "Kuntur no responde. ¿Sigue abierto en la terminal?");
  }
}

export function obtenerSesion(): Promise<Sesion> {
  sesion ??= enviar("/session")
    .then((r) => leer<Sesion>(r))
    .catch((e: unknown) => {
      sesion = null;
      throw e;
    });
  return sesion;
}

export async function api<T>(ruta: string, metodo = "GET", cuerpo?: unknown): Promise<T> {
  if (metodo === "GET") return leer<T>(await enviar(ruta));
  const intentar = async () =>
    leer<T>(
      await enviar(ruta, {
        method: metodo,
        headers: { "Content-Type": "application/json", "X-CSRF-Token": (await obtenerSesion()).csrf },
        body: cuerpo === undefined ? undefined : JSON.stringify(cuerpo),
      }),
    );
  try {
    return await intentar();
  } catch (e) {
    // El token cambia cuando Kuntur se reinicia con la página abierta.
    if (!(e instanceof ErrorApi) || e.codigo !== "csrf") throw e;
    sesion = null;
    return intentar();
  }
}

export const useSesion = () => useQuery({ queryKey: ["sesion"], queryFn: obtenerSesion });
export const useModulos = () => useQuery({ queryKey: ["modulos"], queryFn: () => api<Modulo[]>("/modules") });
export const useAjustes = () => useQuery({ queryKey: ["ajustes"], queryFn: () => api<Ajustes>("/settings") });
export const useHistorial = () => useQuery({ queryKey: ["historial"], queryFn: () => api<EscaneoBreve[]>("/scans?limit=20") });
export const useCache = () =>
  useQuery({ queryKey: ["cache"], queryFn: () => api<{ entries: number; ttl_h: number }>("/cache/stats") });
