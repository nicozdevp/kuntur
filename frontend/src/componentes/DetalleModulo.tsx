import { useMutation } from "@tanstack/react-query";
import { api, useModulos } from "../api";
import { avisar, consultas, repetir, useEstado } from "../estado";
import type { Modulo, Observable } from "../tipos";
import { COLOR_VEREDICTO, esFallo, fecha, neutralizar, titular } from "../vista";
import { Insignia } from "./Insignia";
import { Panel } from "./Panel";

const VENTANAS: Record<number, string> = { 1: "segundo", 60: "minuto", 3600: "hora", 86400: "día", 604800: "semana", 2592000: "30 días" };
const TERMINOS = {
  allowed: "Permite el uso en el trabajo.",
  restricted: "Su plan gratuito no permite el uso en el trabajo.",
  unverified: "Términos de uso en el trabajo sin confirmar.",
};

export function DetalleModulo({ id, actual: o }: { id: string; actual: Observable | null }) {
  const m = useModulos().data?.find((x) => x.id === id);
  const { defang, corriendo } = useEstado();
  const cambiar = useMutation({
    mutationFn: (c: { enabled?: boolean; licensed?: boolean }) => api<Modulo[]>(`/modules/${id}`, "PATCH", c),
    onSuccess: (d) => consultas.setQueryData(["modulos"], d),
    onError: avisar,
  });
  if (!m) return null;
  const r = o?.modules.find((x) => x.module === id);
  const consultable = o !== null && m.types.includes(o.type) && !["LICENSE", "NO KEY", "OFF", "PENDING", "NOT INSTALLED"].includes(m.badge);

  return (
    <Panel titulo={m.name}>
      <div className="flex flex-wrap items-center gap-2">
        <Insignia texto={m.badge} />
        <span className="text-xs text-tenue">{m.detail || (m.last ? `Última consulta: ${fecha(m.last.at)}` : "Sin consultas todavía")}</span>
      </div>

      {r && o && (
        <>
          <p className={`font-mono text-xs uppercase ${esFallo(r) ? "text-critico-claro" : (COLOR_VEREDICTO[r.verdict] ?? "text-tenue")}`}>
            {r.status === "ok" ? r.verdict : r.status.replace("_", " ")}
          </p>
          <p className="font-mono text-2xl font-bold wrap-anywhere">{titular(r)}</p>
          <p className="wrap-anywhere">{neutralizar(r.summary, o, defang)}</p>
          {r.source_url?.startsWith("https://") && !defang && (
            <a href={r.source_url} target="_blank" rel="noopener noreferrer" className="text-acento-claro underline">
              Ver en {m.name}
            </a>
          )}
          <h3 className="titulo">Normalized response</h3>
          <pre
            tabIndex={0}
            className="max-h-96 overflow-auto rounded-md border border-borde bg-consola p-3 font-mono text-xs break-all whitespace-pre-wrap"
          >
            {neutralizar(JSON.stringify(r, null, 2), o, defang)}
          </pre>
        </>
      )}
      {consultable && (
        <button type="button" className="boton boton-fuerte min-h-11" disabled={corriendo} onClick={() => void repetir(id, o)}>
          {corriendo ? "Consultando…" : "Re-run only this module"}
        </button>
      )}

      {m.implemented && (
        <>
          <h3 className="titulo">Uso</h3>
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={m.enabled}
              disabled={cambiar.isPending}
              onChange={(e) => cambiar.mutate({ enabled: e.target.checked })}
            />
            Consultar esta fuente
          </label>
          {m.work_use === "restricted" && (
            <label className="flex items-start gap-2">
              <input
                type="checkbox"
                className="mt-1"
                checked={m.licensed}
                disabled={cambiar.isPending}
                onChange={(e) => cambiar.mutate({ licensed: e.target.checked })}
              />
              <span>
                Tengo licencia o permiso para usar esta fuente en el trabajo
                {m.licensed_at && <span className="text-tenue"> (confirmado el {m.licensed_at})</span>}
              </span>
            </label>
          )}
          {m.quota.length > 0 && (
            <ul className="font-mono text-xs text-tenue">
              {m.quota.map((q) => (
                <li key={q.window_s}>
                  {q.used} de {q.limit} consultas por {VENTANAS[q.window_s] ?? `${q.window_s} s`}
                </li>
              ))}
            </ul>
          )}
        </>
      )}
      <p className="text-xs text-tenue">
        {TERMINOS[m.work_use]} {m.scores ? "Cuenta para el puntaje cuando emite un veredicto." : "Solo aporta contexto: no cambia el puntaje."}{" "}
        Admite: {m.types.join(", ")}.
      </p>
      {m.implemented && m.key_name && (
        <div className="flex flex-wrap gap-2">
          <button type="button" className="boton" onClick={() => useEstado.setState({ panel: { tipo: "ajustes" } })}>
            Configurar {m.key_name}
          </button>
          {m.signup_url && (
            <a className="boton" href={m.signup_url} target="_blank" rel="noopener noreferrer">
              Obtener una clave
            </a>
          )}
        </div>
      )}
    </Panel>
  );
}
