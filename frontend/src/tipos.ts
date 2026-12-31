export type Estado = "ok" | "no_key" | "not_installed" | "rate_limit" | "error" | "skipped" | "timeout";
export type Veredicto = "malicious" | "suspicious" | "clean" | "unknown" | "context";

export interface Resultado {
  module: string;
  status: Estado;
  verdict: Veredicto;
  risk: number;
  confirmed: boolean;
  summary: string;
  tags: string[];
  facts: Record<string, unknown>;
  source_url: string | null;
  error_code: string | null;
  from_cache: boolean;
  timestamp: string;
}

export interface Relacion {
  relation: string;
  target_type: string;
  target: string;
  target_defanged: string;
  module: string;
}

export interface Indicador {
  type: string;
  value: string;
  value_defanged: string;
}

/** Lo que cambia con cada resultado: puntaje, tags y relaciones. */
export interface Resumen extends Indicador {
  port: number | null;
  score: number | null;
  label: string;
  tags: string[];
  contributions: { module: string; risk: number; weight: number }[];
  notes: string[];
  relations: Relacion[];
}

export interface Observable extends Resumen {
  modules: Resultado[];
}

export interface Linea {
  ts: string;
  level: "INFO" | "OK" | "WARN" | "ERROR";
  text: string;
}

export type EstadoEscaneo = "running" | "completed" | "partial" | "cancelled" | "failed";

export interface Escaneo {
  id: string;
  profile: string;
  status: EstadoEscaneo;
  created_at: string;
  finished_at: string | null;
  rejected: { input: string; reason: string }[];
  logs: Linea[];
  observables: Observable[];
  seq: number;
  in_progress: [type: string, value: string, module: string][];
}

export interface EscaneoBreve {
  id: string;
  profile: string;
  status: EstadoEscaneo;
  created_at: string;
  observables: (Indicador & { score: number | null; label: string })[];
}

type Ref = [type: string, value: string];

export type Evento = { seq: number; ts: string } & (
  | { type: "scan_started" }
  | { type: "log"; line: Linea }
  | { type: "module_started"; observable: Ref; module: string }
  | { type: "module_result" | "module_error" | "module_skipped"; observable: Ref; result: Resultado }
  | { type: "score_updated"; observable: Ref; overview: Resumen }
  | { type: "scan_completed" | "scan_cancelled"; status: EstadoEscaneo }
);

export interface Modulo {
  id: string;
  name: string;
  group: string;
  types: string[];
  badge: string;
  detail: string;
  implemented: boolean;
  enabled: boolean;
  work_use: "allowed" | "restricted" | "unverified";
  licensed: boolean;
  licensed_at: string | null;
  key_name: string | null;
  key_required: boolean;
  signup_url: string | null;
  scores: boolean;
  last: { status: Estado; error_code: string | null; at: string } | null;
  quota: { limit: number; window_s: number; used: number }[];
}

export interface Ajustes {
  usage_profile: "work" | "personal";
  profile_locked: boolean;
  internal_domains: string[];
  default_internal_domains: string[];
  config_path: string;
  warnings: string[];
  cache_ttl_h: number;
  base_s: number;
  retention_days: number;
  keys: {
    name: string;
    modules: string[];
    signup_url: string;
    configured: boolean;
    last4: string | null;
    from_environment: boolean;
  }[];
}

export interface Clasificacion {
  observables: (Indicador & { sensitive: string | null })[];
  rejected: { input: string; reason: string }[];
}

export interface Diferencia {
  previous: { id: string; created_at: string; profile: string } | null;
  score?: [number | null, number | null];
  label?: [string, string];
  tags_added?: string[];
  tags_removed?: string[];
  verdicts?: { module: string; before: string | null; after: string | null }[];
}
