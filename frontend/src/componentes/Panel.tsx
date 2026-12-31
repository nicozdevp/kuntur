import { type ReactNode, useEffect, useRef } from "react";
import { useEstado } from "../estado";

const cerrar = () => useEstado.setState({ panel: null });

/** Panel lateral. `showModal` entrega el foco, Esc y el bloqueo del fondo. */
export function Panel({ titulo, ancho = "w-[420px]", children }: { titulo: string; ancho?: string; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (d && !d.open) d.showModal();
    // showModal enfoca el primer botón e ignora el autoFocus de React.
    d?.querySelector<HTMLElement>("[data-foco]")?.focus();
    return () => d?.close();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-label={titulo}
      onCancel={(e) => {
        e.preventDefault();
        cerrar();
      }}
      onMouseDown={(e) => e.target === ref.current && cerrar()}
      className={`fixed inset-y-0 right-0 left-auto m-0 h-dvh max-h-none max-w-full border-l border-borde2 bg-card text-texto ${ancho}`}
    >
      <div className="flex min-h-full flex-col gap-4 p-5">
        <div className="flex items-center justify-between gap-3">
          <h2 className="text-lg font-bold">{titulo}</h2>
          <button type="button" className="boton" onClick={cerrar}>
            Close
          </button>
        </div>
        {children}
      </div>
    </dialog>
  );
}
