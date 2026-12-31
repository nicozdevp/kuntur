const COLORES: Record<string, string> = {
  OK: "border-exito-borde bg-exito-fondo text-exito",
  READY: "border-acento-fondo bg-acento-tenue text-acento-claro",
  "NO KEY": "border-aviso-borde bg-aviso-fondo text-aviso",
  ERROR: "border-critico-borde bg-critico-fondo text-critico-claro",
  LIMIT: "border-critico-borde bg-critico-fondo text-critico-claro",
};

export function Insignia({ texto }: { texto: string }) {
  return (
    <span
      className={`shrink-0 rounded border px-1.5 py-px font-mono text-[10px] ${COLORES[texto] ?? "border-borde2 bg-sub text-tenue"}`}
    >
      {texto}
    </span>
  );
}
