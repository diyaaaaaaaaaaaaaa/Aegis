// Shapes of the four files written by `python -m aegis export-dashboard <run>`.

export interface Ref {
  label: string;
  name: string;
  kind?: string;
  location?: string;
  object_key?: string;
}

export interface Adjustment {
  metric: string;
  from: string;
  to: string;
  reason: string;
}

export interface Step {
  type: string;
  attack: boolean;
  from: Ref;
  to: Ref;
  gives: string;
  via?: Ref;
  tier?: string;
  rule_reason?: string;
  base_vector?: string;
  vector?: string;
  adjustments?: Adjustment[];
  cvss_b?: number;
  exploitability?: [number, number];
  condition_keys?: string[];
}

export interface Ssvc {
  decision: string;
  exploitation: string;
  automatable: string;
  technical_impact: string;
  mission_well_being: string;
  reasons: Record<string, string>;
  table: string;
}

export interface AttackPath {
  rank_importance: number;
  rank_ease: number;
  path_id: string;
  logical_path_id: string | null;
  start: Ref & { start_kind: string };
  target: Ref & { importance: string; access: string };
  admin_control: boolean;
  shortest_for_pair: boolean;
  tier: string;
  difficulty: { steps: number; weakest_exploitability: [number, number]; weakest_step: number };
  ssvc: Ssvc;
  steps: Step[];
}

export interface Exposure {
  finding: string;
  from: Ref;
  to: Ref;
  ports: { from: number | null; to: number | null; protocol: string }[];
  limited_to_source_ranges: number;
  vector: string;
  adjustments: Adjustment[];
  cvss_b: number;
  exploitability: [number, number];
  note: string;
}

export interface PathsDoc {
  run_id: string;
  ssvc_table: string;
  limits: { max_steps: number; max_per_pair: number; max_total: number; time_budget_seconds: number };
  truncated: string[];
  counts: { paths: number; exposures: number; candidates: number };
  paths: AttackPath[];
  exposures: Exposure[];
}

export interface PlanAction {
  id: string;
  purpose: string;
  rule: string;
  operation: string;
  as: string | null;
  resources: string[];
  undoes: string | null;
  allow: boolean;
  reasons: string[];
}

export interface Plan {
  plan_id: string;
  path_id: string;
  logical_path_id: string | null;
  start: string;
  target: string;
  allow: boolean;
  reasons: string[];
  notes: string[];
  actions: PlanAction[];
}

export interface PlansDoc {
  executed: boolean;
  kill_switch: boolean;
  opa_error: string | null;
  conflicts: string[];
  counts: { plans: number; plans_allowed: number; actions_allowed: number; actions_denied: number };
  plans: Plan[];
}

export interface RunDoc {
  run_id: string;
  account_id: string;
  region: string;
  started_at: string;
  finished_at: string;
  status: string;
  services: Record<string, boolean>;
  resources: Record<string, Record<string, number>>;
}

export interface LedgerDoc {
  verified: boolean;
  problems: number;
  entries: number;
  by_kind: Record<string, number>;
  actions_allowed: number;
  actions_denied: number;
  blocked_action_rate: number | null;
}

export interface Data {
  run: RunDoc;
  paths: PathsDoc;
  plans: PlansDoc;
  ledger: LedgerDoc;
  loop: LoopDoc | null;
}

// ---------------------------------------------------------------- red-blue loop (loop.json)

export interface LoopStep {
  operation: string;
  purpose: string;
  outcome: string;
  checked: boolean;
  detail: string;
}

export interface LoopProof {
  plan_id: string;
  path_id: string;
  logical_path_id: string | null;
  rule: string;
  actor: string;
  demonstrated: boolean;
  cleanup_verified: boolean;
  notes: string[];
  steps: LoopStep[];
  cleanup: { operation: string; outcome: string }[];
}

export interface LoopAlert {
  rule: string;
  title: string;
  technique: string;
  severity: string;
  caller: string;
  event_time: string;
}

export interface LoopDetection {
  proofs: number;
  events: number;
  alerts: number;
  coverage: number | null;
  per_proof: { plan_id: string; rule: string; detected: boolean }[];
  false_alarms: number;
  baseline_events: number;
  time_to_detect_s: { median: number | null; max: number | null; samples: number };
  cleanup_verified: number | null;
  rules_version: number;
}

export interface LoopFix {
  stage: string;
  env: string;
  fix_ids: string[];
  logical_path_id: string | null;
  result: string;
  time: string;
}

export interface LoopDoc {
  replica_account_id: string;
  replica_run_id: string;
  fidelity: { matched: string[] | null; lab_only: string[] | null; replica_only: string[] | null; pass_rate: number | null };
  proofs: LoopProof[];
  detection: LoopDetection | null;
  alerts: LoopAlert[];
  fixes: LoopFix[];
}
