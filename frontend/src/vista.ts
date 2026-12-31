import type { Indicador, Observable, Resultado } from "./tipos";

const texto = (v: unknown) => (typeof v === "string" && v ? v : null);
const numero = (v: unknown) => (typeof v === "number" ? v : null);
const lista = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);

export function dias(desde: unknown, ahora = Date.now()): number | null {
  const t = Date.parse(texto(desde) ?? "");
  return Number.isNaN(t) ? null : Math.max(0, Math.floor((ahora - t) / 86_400_000));
}

/** El dato principal de una tarjeta. La frase que lo explica es el `summary` de la fuente. */
export function titular(r: Resultado): string {
  if (r.status !== "ok") return "—";
  const f = r.facts;
  const con = (v: unknown, sufijo = "") => (v === null || v === undefined ? null : `${v}${sufijo}`);
  const valores: Record<string, () => string | null> = {
    virustotal: () => (numero(f.engines) === null ? null : `${f.malicious} / ${f.engines}`),
    abuseipdb: () => con(numero(f.abuse_score), "%"),
    threatfox: () => con(numero(f.confidence), "%"),
    ipqs: () => con(numero(f.fraud_score)),
    otx: () => con(numero(f.pulses)),
    pulsedive: () => texto(f.risk),
    urlhaus: () => con(numero(f.urls), " URLs") ?? texto(f.url_status) ?? texto(f.match),
    urlscan: () => (numero(f.scans) === null ? null : `${f.malicious_scans} / ${f.scans}`),
    malwarebazaar: () => texto(f.signature),
    feodo: () => texto(f.malware),
    greynoise: () => texto(f.classification),
    internetdb: () => (Array.isArray(f.ports) ? `${f.ports.length} ${f.ports.length === 1 ? "port" : "ports"}` : null),
    ripestat: () => texto(lista(f.asn)[0]),
    ipinfo: () => texto(f.country),
    rdap: () => con(dias(f.created), " days"),
    crtsh: () => con(numero(f.certificates)),
    wayback: () => texto(f.first_capture)?.slice(0, 4) ?? null,
    hudsonrock: () => con(numero(f.infected_devices) ?? numero(f.employees)),
    xposedornot: () => (Array.isArray(f.breaches) ? String(f.breaches.length) : null),
    github: () => texto(f.login),
    etherscan: () => (texto(f.balance_wei) ? `${(Number(f.balance_wei) / 1e18).toFixed(3)} ETH` : null),
  };
  return valores[r.module]?.() ?? "—";
}

/** Texto de una fuente, sin enlaces ni el indicador activo cuando DEFANGED está en YES. */
export function neutralizar(t: string, o: Indicador | null, defang: boolean): string {
  if (!defang) return t;
  const limpio = t.replace(/\bhttp(?=s?:\/\/)/gi, "hxxp");
  return o && o.value !== o.value_defanged ? limpio.replaceAll(o.value, o.value_defanged) : limpio;
}

/** Datos breves del overview, tomados de las fuentes de contexto. */
export function ficha(o: Observable): [string, string][] {
  const de = (id: string) => o.modules.find((m) => m.module === id && m.status === "ok")?.facts ?? {};
  const [ip, ripe, rdap] = [de("ipinfo"), de("ripestat"), de("rdap")];
  const filas: [string, string | null][] = [
    ["ASN", texto(lista(ripe.asn)[0]) ?? texto(ip.org)?.split(" ")[0] ?? null],
    ["Location", [texto(ip.city), texto(ip.country)].filter(Boolean).join(", ") || null],
    ["Hosting", texto(ip.org)?.replace(/^AS\d+\s*/, "") ?? null],
    ["Registered", texto(rdap.created)?.slice(0, 10) ?? null],
    ["Registrar", texto(rdap.registrar)],
    ["Certificates", numero(de("crtsh").certificates)?.toString() ?? null],
  ];
  return filas.filter((x): x is [string, string] => Boolean(x[1]));
}

export function ubicacion(o: Observable | null): { lat: number; lon: number; lugar: string } | null {
  const f = o?.modules.find((m) => m.module === "ipinfo" && m.status === "ok")?.facts;
  const [lat, lon] = (texto(f?.loc) ?? "").split(",").map(Number);
  if (lat === undefined || lon === undefined || !Number.isFinite(lat) || !Number.isFinite(lon)) return null;
  return { lat, lon, lugar: [texto(f?.city), texto(f?.country)].filter(Boolean).join(", ") };
}

export const COLOR_ETIQUETA: Record<string, string> = {
  "CRITICAL THREAT": "text-critico-claro",
  "HIGH RISK": "text-alto",
  SUSPICIOUS: "text-aviso",
  "LOW RISK": "text-exito",
};

export const COLOR_VEREDICTO: Record<string, string> = {
  malicious: "text-critico-claro",
  suspicious: "text-aviso",
  clean: "text-exito",
  context: "text-acento-claro",
};

export const esFallo = (r: Resultado) => ["error", "timeout", "rate_limit"].includes(r.status);
export const omitida = (r: Resultado) => ["skipped", "no_key", "not_installed"].includes(r.status);
export const hora = (iso: string) => new Date(iso).toLocaleTimeString("es", { hour12: false });
export const fecha = (iso: string) => new Date(iso).toLocaleString("es", { dateStyle: "medium", timeStyle: "short" });
