import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api, useModulos } from "../api";
import { useEstado } from "../estado";
import type { Diferencia, Observable } from "../tipos";
import { COLOR_ETIQUETA, fecha, ficha, neutralizar } from "../vista";

function Dona({ o }: { o: Observable }) {
  const largo = 2 * Math.PI * 62;
  return (
    <div
      role="img"
      aria-label={o.score === null ? `Riesgo sin calcular: ${o.label}` : `Riesgo ${o.score} de 100: ${o.label}`}
      className={`relative size-[148px] shrink-0 ${COLOR_ETIQUETA[o.label] ?? "text-tenue"}`}
    >
      <svg viewBox="0 0 148 148" aria-hidden="true">
        <circle cx="74" cy="74" r="62" fill="none" strokeWidth="13" className="stroke-borde" />
        {!!o.score && (
          <circle
            cx="74"
            cy="74"
            r="62"
            fill="none"
            stroke="currentColor"
            strokeWidth="13"
            strokeDasharray={`${(largo * o.score) / 100} ${largo}`}
            transform="rotate(-90 74 74)"
          />
        )}
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-texto">
        <span className="text-[11px] text-tenue">RISK</span>
        <b className="font-mono text-[34px] leading-tight">{o.score ?? "—"}</b>
        <span className="font-mono text-xs text-tenue">{o.score === null ? "" : "/100"}</span>
      </div>
    </div>
  );
}

function PorQue({ o }: { o: Observable }) {
  const { data: modulos = [] } = useModulos();
  return (
    <div className="flex min-w-70 flex-[1_1_330px] flex-col gap-2 rounded-md border border-borde bg-consola px-3.5 py-3">
      <h3 className="titulo">Why this score?</h3>
      {o.contributions.map((c) => (
        <div key={c.module} className="grid grid-cols-[104px_minmax(0,1fr)_84px] items-center gap-2.5 text-xs">
          <span className="truncate">{modulos.find((m) => m.id === c.module)?.name ?? c.module}</span>
          <span className="h-[7px] overflow-hidden rounded bg-borde">
            <span
              className={`block h-full ${c.risk >= 0.5 ? "bg-critico" : c.risk > 0 ? "bg-aviso" : "bg-exito"}`}
              style={{ width: `${Math.max(c.risk * 100, 2)}%` }}
            />
          </span>
          <span className="text-right font-mono text-[11px] text-tenue">
            {c.risk.toFixed(2)} × {c.weight}
          </span>
        </div>
      ))}
      <p className="text-xs text-tenue">
        {[...(o.contributions.length ? ["Promedio ponderado: riesgo × peso de cada fuente."] : []), ...o.notes].join(" ") ||
          "Todavía no hay fuentes que opinen."}
      </p>
    </div>
  );
}

function Comparacion({ id, o }: { id: string; o: Observable }) {
  const { data: modulos = [] } = useModulos();
  const { data: d, error } = useQuery({
    queryKey: ["diff", id, o.type, o.value],
    queryFn: () =>
      api<Diferencia>(`/scans/${id}/diff?type=${encodeURIComponent(o.type)}&value=${encodeURIComponent(o.value)}`),
    gcTime: 0,
  });
  if (error) return <p className="text-xs text-critico-claro">{error.message}</p>;
  if (!d) return <p className="text-xs text-tenue">Comparando…</p>;
  if (!d.previous) return <p className="text-xs text-tenue">No hay un escaneo anterior de este indicador.</p>;
  const cambios = [
    ...(d.score?.[0] !== d.score?.[1] || d.label?.[0] !== d.label?.[1]
      ? [`Riesgo: ${d.score?.[0] ?? "—"} (${d.label?.[0]}) → ${d.score?.[1] ?? "—"} (${d.label?.[1]})`]
      : []),
    ...(d.tags_added?.map((t) => `Tag nuevo: ${t}`) ?? []),
    ...(d.tags_removed?.map((t) => `Tag que ya no está: ${t}`) ?? []),
    ...(d.verdicts?.map(
      (v) => `${modulos.find((m) => m.id === v.module)?.name ?? v.module}: ${v.before ?? "no se consultó"} → ${v.after ?? "no se consultó"}`,
    ) ?? []),
  ];
  return (
    <div className="rounded-md border border-borde bg-consola p-3 text-xs">
      <p className="text-tenue">
        Contra el escaneo del {fecha(d.previous.created_at)}, perfil {d.previous.profile}:
      </p>
      {cambios.length ? (
        <ul className="mt-1 list-disc pl-5 font-mono">
          {cambios.map((c) => (
            <li key={c}>{c}</li>
          ))}
        </ul>
      ) : (
        <p className="mt-1">Sin cambios.</p>
      )}
    </div>
  );
}

export function Resumen({ actual: o }: { actual: Observable | null }) {
  const { escaneo, defang, corriendo } = useEstado();
  const [comparar, ponerComparar] = useState(false);
  if (!o || !escaneo) {
    return (
      <section className="card" aria-label="INVESTIGATION OVERVIEW">
        <h2 className="titulo">INVESTIGATION OVERVIEW</h2>
        <p className="mt-3 text-tenue">Escribe un indicador y pulsa RUN para ver aquí su riesgo.</p>
      </section>
    );
  }
  const vacio = corriendo && !o.contributions.length && o.score === null;
  return (
    <section className="card flex flex-col gap-3" aria-label="INVESTIGATION OVERVIEW">
      <div className="flex items-center justify-between gap-3">
        <h2 className="titulo">INVESTIGATION OVERVIEW</h2>
        <button
          type="button"
          className="boton"
          aria-expanded={comparar}
          disabled={corriendo}
          onClick={() => ponerComparar(!comparar)}
        >
          Compare with previous scan
        </button>
      </div>
      {comparar && !corriendo && <Comparacion id={escaneo.id} o={o} />}
      <div className="flex flex-wrap items-center gap-x-8 gap-y-4">
        <Dona o={o} />
        <div className="flex min-w-60 flex-[1_1_270px] flex-col gap-2.5">
          <p className="font-mono text-lg font-bold wrap-anywhere">
            {o.type === "username" && "@"}
            {defang ? o.value_defanged : o.value}
          </p>
          <p className={`text-[15px] font-bold ${COLOR_ETIQUETA[o.label] ?? "text-tenue"}`}>
            {vacio ? "CONSULTANDO…" : o.label}
          </p>
          {o.tags.length > 0 && (
            <ul className="flex flex-wrap gap-1.5" aria-label="Tags">
              {o.tags.map((t) => (
                <li key={t} className="etiqueta wrap-anywhere uppercase">
                  {neutralizar(t, o, defang)}
                </li>
              ))}
            </ul>
          )}
          <dl className="flex flex-wrap gap-x-6 gap-y-1.5">
            {ficha(o).map(([k, v]) => (
              <div key={k}>
                <dt className="text-xs text-tenue">{k}</dt>
                <dd className="font-mono text-xs">{neutralizar(v, o, defang)}</dd>
              </div>
            ))}
          </dl>
        </div>
        <PorQue o={o} />
      </div>
    </section>
  );
}
