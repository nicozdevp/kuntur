import { Menu } from "lucide-react";
import { useAjustes, useCache, useSesion } from "../api";
import { useEstado } from "../estado";

const abrirAjustes = () => useEstado.setState({ panel: { tipo: "ajustes" } });

function Condor() {
  return (
    <svg width="52" height="34" viewBox="0 0 104 68" aria-hidden="true" className="shrink-0">
      <path
        d="M52 24C44 13 28 7 2 9l13 7-10 1 14 6-9 2 15 4-7 4c14 1 24 0 31 4l-3 21 6-5 6 5-3-21c7-4 17-3 31-4l-7-4 15-4-9-2 14-6-10-1 13-7C76 7 60 13 52 24Z"
        className="fill-acento"
      />
      <path d="M45 25c4 4 10 4 14 0l-2 6H47Z" className="fill-texto" />
      <circle cx="52" cy="19" r="4.5" className="fill-texto" />
    </svg>
  );
}

export function Cabecera() {
  const { defang, escaneo, corriendo } = useEstado();
  const sesion = useSesion().data;
  const perfil = useAjustes().data?.usage_profile;
  const ttl = useCache().data?.ttl_h;
  const listo = escaneo && !corriendo;
  return (
    <header className="flex flex-wrap items-center gap-x-4 gap-y-3 border-b border-borde bg-lateral px-5 py-3">
      <button
        type="button"
        className="boton ancho:hidden"
        aria-label="Mostrar u ocultar las fuentes"
        onClick={() => useEstado.setState((s) => ({ lateral: !s.lateral }))}
      >
        <Menu size={16} />
      </button>
      <Condor />
      <div className="min-w-60 flex-1">
        <h1 className="text-lg leading-tight font-bold">KUNTUR // OSINT &amp; IOC INVESTIGATOR</h1>
        <p className="font-mono text-xs text-tenue">
          v{sesion?.version ?? "…"} — Local Instance · {location.host}
        </p>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <button type="button" className="boton border-exito-borde bg-exito-fondo text-exito" onClick={abrirAjustes}>
          LOCAL CACHE: ON ({ttl ?? "…"}h)
        </button>
        <button type="button" className="boton" onClick={abrirAjustes}>
          PROFILE: {perfil?.toUpperCase() ?? "…"}
        </button>
        <button
          type="button"
          className="boton text-acento-claro"
          aria-pressed={defang}
          onClick={() => useEstado.setState({ defang: !defang })}
        >
          DEFANGED: {defang ? "YES" : "NO"}
        </button>
        <button type="button" className="boton" onClick={() => useEstado.setState({ panel: { tipo: "historial" } })}>
          HISTORY
        </button>
        <div className="flex items-center rounded-md border border-borde bg-sub">
          <span className="pl-3 text-xs text-tenue">EXPORT</span>
          {(["json", "md", "html"] as const).map((f) => {
            const nombre = f === "md" ? "MARKDOWN" : f.toUpperCase();
            const clase = "boton border-0 bg-transparent";
            return listo ? (
              <a key={f} className={clase} href={`/api/scans/${escaneo.id}/export?format=${f}&defang=${defang}`} download>
                {nombre}
              </a>
            ) : (
              <button key={f} type="button" className={clase} disabled title="Disponible cuando termine un escaneo">
                {nombre}
              </button>
            );
          })}
        </div>
        <button type="button" className="boton boton-fuerte" onClick={abrirAjustes}>
          SETTINGS
        </button>
      </div>
    </header>
  );
}
