import { type Edge, Handle, type Node, type NodeProps, Position, ReactFlow } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useMemo, useState } from "react";
import { ComposableMap, Geographies, Geography, Marker } from "react-simple-maps";
import tierra from "world-atlas/land-110m.json";
import { useModulos } from "../api";
import { avisar, clave, comoEntrada, useEstado } from "../estado";
import { agrupar } from "../grafo";
import type { Observable } from "../tipos";
import { ubicacion } from "../vista";

type Nodo = Node<{ texto: string; detalle: string; tipo: string }, "ioc">;

const COLORES: Record<string, string> = {
  centro: "border-2 border-acento bg-acento-tenue font-bold",
  malware: "border-critico-borde bg-critico-fondo",
  domain: "border-aviso-borde bg-aviso-fondo",
};

function Tarjeta({ data, selected }: NodeProps<Nodo>) {
  return (
    <div
      className={`w-44 rounded-lg border px-2.5 py-2 text-center font-mono text-[11px] text-texto ${COLORES[data.tipo] ?? "border-borde2 bg-sub"} ${selected ? "outline-2 outline-acento-claro" : ""}`}
    >
      <Handle type="target" position={Position.Top} className="invisible top-1/2! left-1/2!" />
      <Handle type="source" position={Position.Top} className="invisible top-1/2! left-1/2!" />
      <p className="line-clamp-2 wrap-anywhere">{data.texto}</p>
      {data.detalle && <p className="mt-0.5 text-[10px] text-tenue">{data.detalle}</p>}
    </div>
  );
}

const TIPOS_DE_NODO = { ioc: Tarjeta };
const INVESTIGABLES = ["domain", "ipv4", "ipv6", "hash", "email", "username", "url"];

export function Grafo({ actual: o }: { actual: Observable | null }) {
  const defang = useEstado((s) => s.defang);
  const { data: modulos } = useModulos();
  const [elegido, elegir] = useState<string | null>(null);
  const grupos = useMemo(
    () => agrupar(o?.relations ?? [], (id) => modulos?.find((m) => m.id === id)?.name ?? id),
    [o?.relations, modulos],
  );

  const [nodos, aristas] = useMemo(() => {
    if (!o) return [[], []] as [Nodo[], Edge[]];
    const [rx, ry] = [Math.max(230, grupos.length * 36), Math.max(140, grupos.length * 22)];
    const comun = { type: "ioc" as const, origin: [0.5, 0.5] as [number, number], draggable: false };
    const centro: Nodo = {
      ...comun,
      id: "centro",
      position: { x: 0, y: 0 },
      data: { texto: defang ? o.value_defanged : o.value, detalle: "", tipo: "centro" },
    };
    const resto = grupos.map((g, i): Nodo => {
      const angulo = (2 * Math.PI * (i + 0.5)) / grupos.length - Math.PI / 2;
      return {
        ...comun,
        id: g.id,
        position: { x: rx * Math.cos(angulo), y: ry * Math.sin(angulo) },
        data: { texto: defang ? g.textoDefang : g.texto, detalle: g.detalle.join("; "), tipo: g.tipo },
      };
    });
    return [
      [centro, ...resto],
      resto.map((n): Edge => ({ id: `e-${n.id}`, source: "centro", target: n.id, type: "straight", focusable: false, style: { stroke: "var(--color-tenue)" } })),
    ] as [Nodo[], Edge[]];
  }, [o, grupos, defang]);

  const grupo = grupos.find((g) => g.id === elegido);
  const lugar = ubicacion(o);

  function investigar() {
    if (!grupo) return;
    const nuevo = comoEntrada({ type: grupo.tipo, value: grupo.texto, value_defanged: grupo.textoDefang });
    useEstado.setState((s) => ({ texto: s.texto.trim() ? `${s.texto.trim()} | ${nuevo}` : nuevo }));
    scrollTo({ top: 0 });
  }

  return (
    <section className="card flex flex-col gap-3" aria-label="RELATIONSHIP GRAPH & GEOLOCATION">
      <h2 className="titulo flex min-h-9 items-center">RELATIONSHIP GRAPH &amp; GEOLOCATION</h2>
      <div className="grid flex-1 grid-cols-1 gap-3 ancho:grid-cols-[65fr_35fr]">
        <div className="flex h-[380px] min-w-0 flex-col overflow-hidden rounded-md border border-borde bg-consola">
          {grupos.length === 0 ? (
            <p className="m-auto p-4 text-xs text-tenue">
              {o ? "Ninguna fuente informó relaciones." : "Las relaciones que informen las fuentes aparecen aquí."}
            </p>
          ) : (
            <>
              <div className="min-h-0 flex-1">
                <ReactFlow
                  key={`${o ? clave(o) : ""}-${grupos.length}`}
                  nodes={nodos.map((n) => ({ ...n, selected: n.id === elegido }))}
                  edges={aristas}
                  nodeTypes={TIPOS_DE_NODO}
                  forceColorMode="dark"
                  fitView
                  minZoom={0.1}
                  nodesConnectable={false}
                  onNodesChange={(cambios) => {
                    for (const c of cambios) if (c.type === "select" && c.selected) elegir(c.id);
                  }}
                  proOptions={{ hideAttribution: true }}
                  className="bg-transparent!"
                />
              </div>
              <div className="flex min-h-12 flex-wrap items-center gap-2 border-t border-borde px-3 py-1.5 text-xs">
                {grupo ? (
                  <>
                    <span className="min-w-0 flex-1 truncate font-mono" title={grupo.detalle.join("; ")}>
                      {defang ? grupo.textoDefang : grupo.texto}
                    </span>
                    {grupo.modulo ? (
                      <button
                        type="button"
                        className="boton"
                        onClick={() => useEstado.setState({ panel: { tipo: "modulo", id: grupo.modulo! } })}
                      >
                        Ver todas
                      </button>
                    ) : (
                      <button
                        type="button"
                        className="boton"
                        onClick={() =>
                          navigator.clipboard
                            .writeText(defang ? grupo.textoDefang : grupo.texto)
                            .catch(() => avisar("El navegador no permitió copiar."))
                        }
                      >
                        Copy
                      </button>
                    )}
                    {INVESTIGABLES.includes(grupo.tipo) && (
                      <button type="button" className="boton" onClick={investigar}>
                        Agregar a la búsqueda
                      </button>
                    )}
                  </>
                ) : (
                  <span className="text-tenue">Elige un nodo para copiarlo o investigarlo.</span>
                )}
              </div>
            </>
          )}
        </div>
        <div className="flex min-h-40 flex-col justify-center gap-2.5 rounded-md border border-borde bg-consola p-3">
          <ComposableMap
            projection="geoEqualEarth"
            projectionConfig={{ scale: 150 }}
            width={800}
            height={400}
            className="h-auto w-full"
            role="img"
            aria-label={lugar ? `Mapa con la ubicación aproximada: ${lugar.lugar}` : "Mapa sin ubicación"}
          >
            <Geographies geography={tierra as never}>
              {({ geographies }) =>
                geographies.map((g, i) => <Geography key={i} geography={g} tabIndex={-1} className="fill-borde2 outline-none" />)
              }
            </Geographies>
            {lugar && (
              <Marker coordinates={[lugar.lon, lugar.lat]}>
                <circle r={20} className="fill-critico/30" />
                <circle r={8} className="fill-critico stroke-texto stroke-2" />
              </Marker>
            )}
          </ComposableMap>
          {lugar ? (
            <div>
              <b className="font-semibold">{lugar.lugar}</b>
              <p className="font-mono text-xs text-tenue">
                {lugar.lat.toFixed(2)}, {lugar.lon.toFixed(2)} · IPinfo, aproximada
              </p>
            </div>
          ) : (
            <p className="text-xs text-tenue">Sin ubicación. Solo las IP la tienen.</p>
          )}
        </div>
      </div>
    </section>
  );
}
