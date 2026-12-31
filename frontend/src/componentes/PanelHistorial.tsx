import { useMutation } from "@tanstack/react-query";
import { Trash2 } from "lucide-react";
import { api, useHistorial } from "../api";
import { abrir, avisar, consultas, useEstado } from "../estado";
import { COLOR_ETIQUETA, fecha } from "../vista";
import { Panel } from "./Panel";

export function PanelHistorial() {
  const { data, isLoading } = useHistorial();
  const { defang, corriendo } = useEstado();
  const borrar = useMutation({
    mutationFn: (id: string) => api(`/scans/${id}`, "DELETE"),
    onSuccess: (_, id) => {
      if (useEstado.getState().escaneo?.id === id) {
        useEstado.setState({ escaneo: null, textoEscaneado: null, elegido: null });
      }
      return consultas.invalidateQueries({ queryKey: ["historial"] });
    },
    onError: avisar,
  });
  return (
    <Panel titulo="History">
      <p className="text-xs text-tenue">Los últimos 20 escaneos. Abrir uno no consulta ninguna fuente.</p>
      {!isLoading && !data?.length && <p>Todavía no hay escaneos.</p>}
      <ul className="flex flex-col gap-2">
        {data?.map((s) => (
          <li key={s.id} className="flex items-stretch gap-2">
            <button
              type="button"
              className="min-w-0 flex-1 rounded-md border border-borde bg-sub p-3 text-left hover:border-borde2"
              disabled={corriendo}
              onClick={() => void abrir(s.id)}
            >
              <span className="text-xs text-tenue">
                {fecha(s.created_at)} · {s.profile} · {s.status}
              </span>
              {s.observables.map((o) => (
                <span key={o.type + o.value} className="flex justify-between gap-3 font-mono text-xs">
                  <span className="truncate">{defang ? o.value_defanged : o.value}</span>
                  <b className={COLOR_ETIQUETA[o.label] ?? "text-tenue"}>{o.score ?? "—"}</b>
                </span>
              ))}
            </button>
            <button
              type="button"
              className="boton"
              aria-label={`Borrar el escaneo del ${fecha(s.created_at)}`}
              disabled={corriendo || borrar.isPending}
              onClick={() => borrar.mutate(s.id)}
            >
              <Trash2 size={15} />
            </button>
          </li>
        ))}
      </ul>
    </Panel>
  );
}
