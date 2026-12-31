import { expect, test } from "vitest";
import { aplicar, comoEntrada, mayorRiesgo } from "./estado";
import { agrupar } from "./grafo";
import type { Escaneo, Observable, Relacion, Resultado } from "./tipos";
import { neutralizar, titular, ubicacion } from "./vista";

const resultado = (r: Partial<Resultado>): Resultado => ({
  module: "otx", status: "ok", verdict: "unknown", risk: 0, confirmed: false, summary: "", tags: [], facts: {},
  source_url: null, error_code: null, from_cache: false, timestamp: "", ...r,
});
const observable = (value: string, o: Partial<Observable> = {}): Observable => ({
  type: "ipv4", value, value_defanged: value.replaceAll(".", "[.]"), port: null, score: null, label: "NO DATA",
  tags: [], contributions: [], notes: [], relations: [], modules: [], ...o,
});
const escaneo: Escaneo = {
  id: "x", profile: "work", status: "running", created_at: "", finished_at: null, rejected: [], logs: [], seq: 0, in_progress: [],
  observables: [observable("8.8.8.8"), observable("1.1.1.1")],
};

test("los eventos repetidos al reconectar no se aplican dos veces", () => {
  const linea = { ts: "", level: "INFO", text: "a" } as const;
  let [s, curso] = aplicar(escaneo, new Set(), { seq: 1, ts: "", type: "log", line: linea });
  [s, curso] = aplicar(s, curso, { seq: 1, ts: "", type: "log", line: linea });
  expect(s.logs).toHaveLength(1);
  [s, curso] = aplicar(s, curso, { seq: 2, ts: "", type: "module_started", observable: ["ipv4", "8.8.8.8"], module: "otx" });
  expect([...curso]).toEqual(["ipv4|8.8.8.8|otx"]);
  [s, curso] = aplicar(s, curso, { seq: 3, ts: "", type: "module_result", observable: ["ipv4", "8.8.8.8"], result: resultado({}) });
  expect(curso.size).toBe(0);
  expect(s.observables.map((o) => o.modules.length)).toEqual([1, 0]);
  [s] = aplicar(s, curso, { seq: 4, ts: "t", type: "scan_cancelled", status: "cancelled" });
  expect(s.status).toBe("cancelled");
});

test("se abre el indicador de mayor riesgo y los que no tienen puntaje van al final", () => {
  expect(mayorRiesgo([observable("1.1.1.1"), observable("2.2.2.2", { score: 0 }), observable("3.3.3.3", { score: 9 })])).toBe("ipv4|3.3.3.3");
  expect(mayorRiesgo([observable("1.1.1.1"), observable("2.2.2.2", { score: 0 })])).toBe("ipv4|2.2.2.2");
});

test("un fallo nunca muestra un dato", () => {
  expect(titular(resultado({ module: "virustotal", facts: { malicious: 0, engines: 90 } }))).toBe("0 / 90");
  expect(titular(resultado({ module: "virustotal", status: "error", facts: { malicious: 0, engines: 90 } }))).toBe("—");
  expect(titular(resultado({ module: "inventada" }))).toBe("—");
});

test("defang en textos de fuentes", () => {
  const o = observable("8.8.8.8");
  expect(neutralizar("https://a/ con 8.8.8.8", o, true)).toBe("hxxps://a/ con 8[.]8[.]8[.]8");
  expect(neutralizar("https://a/ con 8.8.8.8", o, false)).toBe("https://a/ con 8.8.8.8");
  expect(comoEntrada({ type: "username", value: "a", value_defanged: "a" })).toBe("@a");
});

test("el grafo junta destinos repetidos y agrupa el resto", () => {
  const r = (module: string, target: string): Relacion => ({ module, target, target_defanged: target, target_type: "domain", relation: "x" });
  const nodos = agrupar([r("rdap", "n0"), ...Array.from({ length: 50 }, (_, i) => r("crtsh", `n${i}`))], (id) => id);
  expect(nodos[0]?.detalle).toEqual(["x · rdap", "x · crtsh"]);
  expect(nodos.at(-1)?.texto).toBe("+43 más");
  expect(nodos).toHaveLength(8);
});

test("solo hay ubicación con coordenadas válidas", () => {
  const con = (loc: unknown) => ubicacion(observable("8.8.8.8", { modules: [resultado({ module: "ipinfo", facts: { loc, country: "US" } })] }));
  expect(con("37.4,-122.1")).toEqual({ lat: 37.4, lon: -122.1, lugar: "US" });
  expect(con("x,y")).toBeNull();
  expect(con(undefined)).toBeNull();
});
