export const PRODUCT = 'planbrake';
export const VERSION = '1.0.0';

export type ChangeClassification =
  | 'create'
  | 'update'
  | 'delete'
  | 'replace_delete_before_create'
  | 'replace_create_before_destroy'
  | 'no-op'
  | 'read'
  | 'unknown';

export interface StructuralChange {
  address: string;
  type: string;
  name: string;
  provider: string;
  module: string | null;
  mode: string;
  actions: string[];
  classification: ChangeClassification;
  actionReason?: string;
  replacePaths: (string | number)[][];
  index?: string | number | null;
}

export interface OutputChange {
  address: string;
  actions: string[];
  classification: ChangeClassification;
}

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type FailOn = 'critical' | 'high' | 'medium';

export type RuleId =
  | 'protected-resource'
  | 'stateful-delete-before-create'
  | 'stateful-delete'
  | 'max-destroy-budget'
  | 'max-replace-budget'
  | 'module-max-destroy-budget'
  | 'module-max-replace-budget'
  | 'unrecognized-action'
  | 'resource-drift';

export interface Finding {
  id: string;
  rule: RuleId;
  severity: Severity;
  message: string;
  address?: string;
  type?: string;
  module?: string | null;
  classification?: ChangeClassification;
}

export interface Budget {
  maxDestroy?: number;
  maxReplace?: number;
}

export interface ModuleBudget extends Budget {
  pattern: string;
}

export interface WaiverInput {
  planDigest: string;
  expiresAt: string | number;
  reason?: string;
  approvedBy?: string;
}

export interface NormalizedWaiver {
  planDigest: string;
  expiresAt: number;
  expiresAtIso: string;
  reason?: string;
  approvedBy?: string;
}

export interface PolicyInput {
  version?: number;
  name?: string;
  protected?: string[];
  stateful?: string[];
  budgets?: Budget & { modules?: Record<string, Budget> };
  failOn?: FailOn;
  waivers?: WaiverInput[];
}

export interface NormalizedPolicy {
  name: string;
  protected: string[];
  stateful: string[];
  budgets: {
    maxDestroy: number;
    maxReplace: number;
    modules: Record<string, { maxDestroy: number; maxReplace: number }>;
  };
  failOn: FailOn;
  waivers: NormalizedWaiver[];
}

export interface GateSummary {
  blocked: boolean;
  decision: 'pass' | 'blocked' | 'waived';
  failOn: FailOn;
  counts: Record<Severity, number>;
  blocking: number;
}

export interface ActiveWaiver {
  planDigest: string;
  expiresAt: string;
  reason?: string;
  approvedBy?: string;
}

export interface PlanSummary {
  total: number;
  create: number;
  update: number;
  delete: number;
  replace: number;
  replaceDeleteBeforeCreate: number;
  replaceCreateBeforeDestroy: number;
  noOp: number;
  read: number;
  unknown: number;
  destructive: number;
  drift: number;
  outputs: number;
}

export interface PlanInfo {
  formatVersion: string;
  terraformVersion: string;
  digest: string;
}

export interface ConfigurationSummary {
  providers: string[];
  resourceCount: number;
}

export interface AnalysisBase {
  product: 'planbrake';
  version: string;
  plan: PlanInfo;
  summary: PlanSummary;
  changes: StructuralChange[];
  destructive: StructuralChange[];
  drift: StructuralChange[];
  outputs: OutputChange[];
  configuration: ConfigurationSummary;
  findings: Finding[];
  policy: {
    name: string;
    failOn: FailOn;
    protected: string[];
    stateful: string[];
    budgets: NormalizedPolicy['budgets'];
  };
  gate: GateSummary;
  waiver: ActiveWaiver | null;
}

export interface Analysis extends AnalysisBase {
  svg: string;
}

export class InputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InputError';
  }
}
