import { useQuery } from "@tanstack/react-query";
import { LoaderCircle, TriangleAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../api";
import { clave, escanear, useEstado } from "../estado";
import type { Clasificacion } from "../tipos";
import { COLOR_ETIQUETA } from "../vista";

const TIPOS: Record<string, string> = { ipv4: "IP", ipv6: "IPv6", crypto_address: "ETH" };

function useRetraso(valor: string): string {
  const [lento, poner] = useState(valor);
  useEffect(() => {
    const t = setTimeout(() => poner(valor), 250);
    return () => clearTimeout(t);
  }, [valor]);
  return lento;
}

export function Busqueda({ corriendo, onCancelar }: { corriendo: boolean; onCancelar: () => void }) {
  const { texto, textoEscaneado, escaneo, elegido, defang, sensibles, estimado, enCurso } = useEstado();
  const lento = useRetraso(texto);
  const escaneado = escaneo !== null && texto === textoEscaneado;
  const previa = useQuery({
    queryKey: ["clasificar", lento],
    queryFn: () => api<Clasificacion>("/classify", "POST", { text: lento }),
    enabled: lento.trim() !== "" && !escaneado,
    gcTime: 0,
  }).data;
  const rechazados = escaneado ? escaneo.rejected : texto.trim() ? (previa?.rejected ?? []) : [];
  const ver = (o: { type: string; value: string; value_defanged: string }) =>
    (o.type === "username" ? "@" : "") + (defang ? o.value_defanged : o.value);
  const hechos = escaneo?.observables.reduce((n, o) => n + o.modules.length, 0) ?? 0;
  const actualElegido = elegido ?? (escaneo?.observables[0] ? clave(escaneo.observables[0]) : null);

  return (
    <section className="card flex flex-col gap-3" aria-label="SEARCH TARGET">
      <div className="flex justify-between gap-3">
        <h2 className="titulo">SEARCH TARGET</h2>
        <span className="text-xs text-tenue">Ctrl+Enter ejecuta · Ctrl+K busca</span>
      </div>
      <div className="flex flex-wrap items-start gap-2.5">
        <textarea
          aria-label="Indicadores"
          className="campo field-sizing-content max-h-52 min-h-11 min-w-60 flex-1 resize-none font-mono"
          placeholder="IP, dominio, URL, hash, email, 0x… o @username, separados por | o por líneas"
          rows={1}
          maxLength={20000}
          spellCheck={false}
          autoFocus
          value={texto}
          onChange={(e) => useEstado.setState({ texto: e.target.value, sensibles: null })}
        />
        {corriendo ? (
          <button type="button" className="boton min-h-11 px-5 text-[13px]" onClick={onCancelar} disabled={!escaneo}>
            <LoaderCircle size={16} className="animate-spin" /> CANCEL
          </button>
        ) : (
          <button
            type="button"
            className="boton boton-fuerte min-h-11 px-5 text-[13px] font-semibold"
            onClick={() => void escanear()}
            disabled={!texto.trim()}
          >
            RUN MULTI-IOC RECON
          </button>
        )}
      </div>

      {sensibles && (
        <div role="alertdialog" aria-label="Confirmar envío" className="rounded-md border border-aviso-borde bg-aviso-fondo p-3">
          <p className="flex items-center gap-2 font-semibold">
            <TriangleAlert size={16} /> ¿Enviar estas URLs a servicios externos?
          </p>
          <ul className="my-2 list-disc pl-6 font-mono text-xs break-all">
            {sensibles.map((s) => (
              <li key={s.value}>
                {s.value_defanged}: {s.reason}
              </li>
            ))}
          </ul>
          <div className="flex gap-2">
            <button type="button" className="boton" autoFocus onClick={() => useEstado.setState({ sensibles: null })}>
              No enviar
            </button>
            <button type="button" className="boton" onClick={() => void escanear(true)}>
              Enviar de todos modos
            </button>
          </div>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-2" aria-live="polite">
        {escaneado
          ? escaneo.observables.map((o) => (
              <button
                key={clave(o)}
                type="button"
                aria-pressed={clave(o) === actualElegido}
                onClick={() => useEstado.setState({ elegido: clave(o) })}
                className={`flex max-w-full items-center gap-2 rounded-full border px-3 py-1.5 font-mono text-xs ${
                  clave(o) === actualElegido ? "border-acento bg-acento-tenue" : "border-borde2 bg-sub"
                }`}
              >
                <span className="text-acento-claro">{TIPOS[o.type] ?? o.type.toUpperCase()}</span>
                <span className="truncate">{ver(o)}</span>
                <b className={COLOR_ETIQUETA[o.label] ?? "text-tenue"}>{o.score ?? "—"}</b>
              </button>
            ))
          : texto.trim() &&
            previa?.observables.map((o) => (
              <span key={clave(o)} className="flex max-w-full items-center gap-2 rounded-full border border-borde2 bg-sub px-3 py-1.5 font-mono text-xs">
                <span className="text-acento-claro">{TIPOS[o.type] ?? o.type.toUpperCase()}</span>
                <span className="truncate">{ver(o)}</span>
                {o.sensitive && (
                  <span title={o.sensitive} className="flex items-center gap-1 text-aviso">
                    <TriangleAlert size={13} aria-hidden /> sensible
                  </span>
                )}
              </span>
            ))}
        {!texto.trim() && <span className="text-xs text-tenue">Hasta 10 indicadores por consulta. Acepta defang.</span>}
      </div>
      {rechazados.length > 0 && (
        <ul className="font-mono text-xs break-all text-aviso">
          {rechazados.map((r) => (
            <li key={r.input}>
              {r.input}: {r.reason}
            </li>
          ))}
        </ul>
      )}
      {corriendo && (
        <p className="font-mono text-xs text-tenue" role="status">
          {hechos}/{hechos + enCurso.size} módulos{estimado ? ` · máximo ${estimado} s` : ""}
        </p>
      )}
    </section>
  );
}
