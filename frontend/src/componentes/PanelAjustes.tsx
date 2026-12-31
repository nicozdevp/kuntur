import { useMutation } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { api, useAjustes } from "../api";
import { avisar, consultas, useEstado } from "../estado";
import type { Ajustes } from "../tipos";
import { Panel } from "./Panel";

function alGuardar(d: Ajustes) {
  consultas.setQueryData(["ajustes"], d);
  for (const queryKey of [["modulos"], ["cache"], ["clasificar"]]) void consultas.invalidateQueries({ queryKey });
}

function Clave({ k }: { k: Ajustes["keys"][number] }) {
  const [valor, poner] = useState("");
  const [prueba, ponerPrueba] = useState<{ ok: boolean; message: string } | null>(null);
  const guardar = useMutation({
    mutationFn: (v: string) =>
      v ? api<Ajustes>(`/keys/${k.name}`, "PUT", { value: v }) : api<Ajustes>(`/keys/${k.name}`, "DELETE"),
    onSuccess: (d) => {
      poner("");
      ponerPrueba(null);
      alGuardar(d);
    },
    onError: (e) => ponerPrueba({ ok: false, message: e.message }),
  });
  const probar = useMutation({
    mutationFn: () => api<{ ok: boolean; message: string }>(`/keys/${k.name}/test`, "POST"),
    onSuccess: ponerPrueba,
    onError: (e) => ponerPrueba({ ok: false, message: e.message }),
  });
  const ocupado = guardar.isPending || probar.isPending;
  return (
    <li className="flex flex-col gap-2 rounded-md border border-borde bg-sub p-3">
      <div className="flex flex-wrap justify-between gap-2">
        <b className="font-semibold">{k.modules.join(", ")}</b>
        <span className={`font-mono text-xs ${k.configured ? "text-exito" : "text-tenue"}`}>
          {k.configured ? `configurada${k.last4 ? ` · …${k.last4}` : ""}` : "sin clave"}
        </span>
      </div>
      {k.from_environment ? (
        <p className="text-xs text-tenue">La define la variable de entorno {k.name}.</p>
      ) : (
        <form
          className="flex gap-2"
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            if (valor.trim()) guardar.mutate(valor.trim());
          }}
        >
          <input
            type="password"
            autoComplete="off"
            className="campo min-w-0"
            aria-label={k.name}
            placeholder={k.name}
            value={valor}
            onChange={(e) => poner(e.target.value)}
          />
          <button type="submit" className="boton" disabled={!valor.trim() || ocupado}>
            Guardar
          </button>
        </form>
      )}
      <div className="flex flex-wrap gap-2">
        {k.configured && (
          <button type="button" className="boton" title="Gasta una consulta de tu cuota" disabled={ocupado} onClick={() => probar.mutate()}>
            {probar.isPending ? "Probando…" : "Probar (gasta 1 consulta)"}
          </button>
        )}
        {k.configured && !k.from_environment && (
          <button type="button" className="boton" disabled={ocupado} onClick={() => guardar.mutate("")}>
            Quitar
          </button>
        )}
        <a className="boton" href={k.signup_url} target="_blank" rel="noopener noreferrer">
          Obtener clave
        </a>
      </div>
      {prueba && (
        <p role="status" className={`text-xs ${prueba.ok ? "text-exito" : "text-critico-claro"}`}>
          {prueba.ok ? "Funciona. " : "No funcionó: "}
          {prueba.message}
        </p>
      )}
    </li>
  );
}

function General({ a }: { a: Ajustes }) {
  const [dominios, ponerDominios] = useState(a.internal_domains.join("\n"));
  const [numeros, ponerNumeros] = useState({
    cache_ttl_h: a.cache_ttl_h,
    base_s: a.base_s,
    retention_days: a.retention_days,
  });
  const cambiar = useMutation({
    mutationFn: (c: Partial<Ajustes>) => api<Ajustes>("/settings", "PATCH", c),
    onSuccess: alGuardar,
    onError: avisar,
  });
  const campos = [
    ["cache_ttl_h", "Vigencia de la caché (horas)", 1, 168],
    ["base_s", "Tiempo base por escaneo (segundos)", 15, 300],
    ["retention_days", "Conservar el historial (días)", 1, 365],
  ] as const;
  return (
    <>
      <fieldset className="flex flex-col gap-2" disabled={a.profile_locked || cambiar.isPending}>
        <legend className="titulo mb-2">Perfil de uso</legend>
        {(
          [
            ["work", "WORK", "Indicadores de tu trabajo. Apaga las fuentes que no permiten uso laboral gratuito."],
            ["personal", "PERSONAL", "Laboratorio, estudio y casos propios. Usa todas las que tengan clave."],
          ] as const
        ).map(([valor, nombre, texto]) => (
          <label key={valor} className="flex cursor-pointer items-start gap-2 rounded-md border border-borde bg-sub p-3">
            <input
              type="radio"
              name="perfil"
              className="mt-1"
              checked={a.usage_profile === valor}
              onChange={() => cambiar.mutate({ usage_profile: valor })}
            />
            <span>
              <b className="font-semibold">{nombre}</b>
              <br />
              <span className="text-xs text-tenue">{texto}</span>
            </span>
          </label>
        ))}
        {a.profile_locked && <p className="text-xs text-aviso">Quedó fijado al abrir Kuntur o por una variable de entorno.</p>}
      </fieldset>
      <form
        className="flex flex-col gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          const internal_domains = dominios.toLowerCase().split(/[\s,]+/).map((d) => d.replace(/^\.+|\.+$/g, "")).filter(Boolean);
          // Si los fija una variable de entorno, el servidor rechaza el cambio: solo se envían si cambiaron.
          const cambiaron = internal_domains.join() !== a.internal_domains.join();
          cambiar.mutate({ ...numeros, ...(cambiaron ? { internal_domains } : {}) });
        }}
      >
        <label>
          <span className="titulo">Dominios internos, uno por línea</span>
          <textarea className="campo mt-1 min-h-20 font-mono text-xs" value={dominios} onChange={(e) => ponerDominios(e.target.value)} />
          <span className="text-xs text-tenue">
            Nunca se envían a terceros. Ya se bloquean: {a.default_internal_domains.join(", ")}.
          </span>
        </label>
        {campos.map(([k, texto, min, max]) => (
          <label key={k} className="flex items-center justify-between gap-3">
            {texto}
            <input
              type="number"
              className="campo w-24"
              required
              min={min}
              max={max}
              value={numeros[k]}
              onChange={(e) => ponerNumeros({ ...numeros, [k]: e.target.valueAsNumber })}
            />
          </label>
        ))}
        <button type="submit" className="boton boton-fuerte" disabled={cambiar.isPending}>
          {cambiar.isSuccess && !cambiar.isPending ? "Guardado" : "Guardar ajustes"}
        </button>
      </form>
    </>
  );
}

export function PanelAjustes() {
  const { data: a, error } = useAjustes();
  const corriendo = useEstado((s) => s.corriendo);
  const [confirmar, ponerConfirmar] = useState(false);
  const borrar = useMutation({
    mutationFn: (que: "cache" | "history") => api(`/${que}`, "DELETE"),
    onSuccess: (_, que) => {
      ponerConfirmar(false);
      if (que === "history") useEstado.setState({ escaneo: null, textoEscaneado: null, elegido: null });
      return consultas.invalidateQueries();
    },
    onError: avisar,
  });
  return (
    <Panel titulo="Settings" ancho="w-[520px]">
      {error && <p className="text-critico-claro">{error.message}</p>}
      {a && (
        <>
          {a.warnings.map((w) => (
            <p key={w} className="rounded-md border border-aviso-borde bg-aviso-fondo p-3 text-xs">
              {w}
            </p>
          ))}
          <General a={a} />
          <h3 className="titulo">API keys</h3>
          <p className="text-xs text-tenue">
            Se guardan en <code className="font-mono break-all">{a.config_path}</code>, junto con el perfil y los dominios
            internos. La terminal usa el mismo archivo. Esta página nunca vuelve a mostrar una clave completa.
          </p>
          <ul className="flex flex-col gap-2.5">
            {a.keys.map((k) => (
              <Clave key={k.name} k={k} />
            ))}
          </ul>
          <h3 className="titulo">Datos guardados</h3>
          <div className="flex flex-wrap gap-2">
            <button type="button" className="boton" disabled={borrar.isPending} onClick={() => borrar.mutate("cache")}>
              Borrar caché
            </button>
            {confirmar ? (
              <>
                <button type="button" className="boton border-critico-borde bg-critico-fondo" disabled={borrar.isPending} onClick={() => borrar.mutate("history")}>
                  Sí, borrar todo el historial
                </button>
                <button type="button" className="boton" onClick={() => ponerConfirmar(false)}>
                  No
                </button>
              </>
            ) : (
              <button type="button" className="boton" disabled={corriendo} onClick={() => ponerConfirmar(true)}>
                Borrar historial
              </button>
            )}
          </div>
        </>
      )}
    </Panel>
  );
}
