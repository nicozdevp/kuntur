import { useState } from "react";
import { clave, useEstado } from "../estado";
import type { Observable } from "../tipos";

export function Sherlock({ actual }: { actual: Observable | null }) {
  const { escaneo, enCurso, defang } = useEstado();
  const [soloEncontradas, poner] = useState(false);
  const o = actual?.type === "username" ? actual : escaneo?.observables.find((x) => x.type === "username");
  const r = o?.modules.find((m) => m.module === "sherlock");
  const buscando = o && enCurso.has(`${clave(o)}|sherlock`);
  const cuentas = r?.status === "ok" ? Object.entries((r.facts.accounts ?? {}) as Record<string, string>) : [];
  const ausentes = r?.status === "ok" ? ((r.facts.not_found ?? []) as string[]) : [];
  const total = cuentas.length + ausentes.length;

  return (
    <section className="card flex flex-col gap-3" aria-label="SHERLOCK USERNAME CROSS-CHECK">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="titulo">SHERLOCK USERNAME CROSS-CHECK</h2>
        {total > 0 && (
          <button type="button" className="boton" aria-pressed={soloEncontradas} onClick={() => poner(!soloEncontradas)}>
            {soloEncontradas ? "Show all" : "Only found"}
          </button>
        )}
      </div>
      {!o && <p className="text-xs text-tenue">Agrega un @username para buscar cuentas con ese nombre.</p>}
      {buscando && <p className="animate-pulse text-xs text-tenue">Buscando cuentas. Puede tardar más de un minuto…</p>}
      {o && !buscando && r && r.status !== "ok" && <p className="text-xs text-tenue">{r.summary}</p>}
      {o && r?.status === "ok" && (
        <>
          <p className="font-mono text-xs">
            @{o.value} · {cuentas.length}/{total} possible accounts
          </p>
          <progress
            aria-label="Cuentas encontradas"
            className="h-1.5 w-full overflow-hidden rounded [&::-moz-progress-bar]:bg-acento [&::-webkit-progress-bar]:bg-borde [&::-webkit-progress-value]:bg-acento"
            value={cuentas.length}
            max={total || 1}
          />
          <ul className="max-h-80 overflow-auto" tabIndex={0} aria-label="Sitios">
            {cuentas.map(([sitio, url]) => (
              <li key={sitio} className="flex items-center justify-between gap-3 border-b border-borde py-2 text-[13px]">
                {defang || !url.startsWith("https://") ? (
                  <span title={url.replace(/^http/, "hxxp")}>{sitio}</span>
                ) : (
                  <a href={url} target="_blank" rel="noopener noreferrer" className="text-acento-claro underline">
                    {sitio}
                  </a>
                )}
                <span className="font-mono text-xs text-exito">possible account</span>
              </li>
            ))}
            {!soloEncontradas &&
              ausentes.map((sitio) => (
                <li key={sitio} className="flex justify-between gap-3 border-b border-borde py-2 text-[13px]">
                  <span>{sitio}</span>
                  <span className="font-mono text-xs text-tenue">not found</span>
                </li>
              ))}
          </ul>
          <p className="text-xs text-tenue">
            El mismo nombre no prueba que sea la misma persona.
            {Number(r.facts.no_answer) > 0 && ` Sitios sin respuesta: ${r.facts.no_answer}.`}
          </p>
        </>
      )}
    </section>
  );
}
