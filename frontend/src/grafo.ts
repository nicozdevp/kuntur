import type { Relacion } from "./tipos";

export interface Grupo {
  id: string;
  texto: string;
  textoDefang: string;
  tipo: string;
  /** «relación · fuente», una por cada fuente que la afirma. */
  detalle: string[];
  /** Solo en los nodos «+N más»: la fuente que tiene el resto. */
  modulo?: string;
}

const POR_FUENTE = 6;

/** Un nodo por destino. Lo que pasa de seis por fuente se junta en «+N más», así nunca llega a 60. */
export function agrupar(relaciones: Relacion[], nombre: (id: string) => string): Grupo[] {
  const nodos = new Map<string, Grupo>();
  const usados = new Map<string, number>();
  const sobran = new Map<string, number>();
  for (const r of relaciones) {
    const id = `${r.target_type}|${r.target}`;
    const detalle = `${r.relation} · ${nombre(r.module)}`;
    const existente = nodos.get(id);
    if (existente) {
      existente.detalle.push(detalle);
      continue;
    }
    const n = usados.get(r.module) ?? 0;
    if (n >= POR_FUENTE) {
      sobran.set(r.module, (sobran.get(r.module) ?? 0) + 1);
      continue;
    }
    usados.set(r.module, n + 1);
    nodos.set(id, { id, texto: r.target, textoDefang: r.target_defanged, tipo: r.target_type, detalle: [detalle] });
  }
  for (const [modulo, n] of sobran) {
    const texto = `+${n} más`;
    nodos.set(`mas|${modulo}`, {
      id: `mas|${modulo}`,
      texto,
      textoDefang: texto,
      tipo: "mas",
      detalle: [nombre(modulo)],
      modulo,
    });
  }
  return [...nodos.values()];
}
