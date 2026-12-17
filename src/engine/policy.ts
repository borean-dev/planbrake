import { isRecord } from './guards';
import type { NormalizedPlan } from './parse';
import {
  InputError,
  type ActiveWaiver,
  type ChangeClassification,
  type FailOn,
  type Finding,
  type GateSummary,
  type NormalizedPolicy,
  type NormalizedWaiver,
  type PolicyInput,
  type Severity,
  type StructuralChange,
} from './types';

export const DEFAULT_PROTECTED = [
  '*.aws_db_instance.*',
  '*.aws_rds_cluster.*',
  '*.aws_rds_cluster_instance.*',
  '*.aws_dynamodb_table.*',
  '*.aws_s3_bucket.*',
  '*.aws_ebs_volume.*',
  '*.aws_efs_file_system.*',
  '*.aws_elasticache_replication_group.*',
  '*.aws_redshift_cluster.*',
  '*.google_sql_database_instance.*',
  '*.azurerm_postgresql_*',
  '*.azurerm_mysql_*',
];

export const DEFAULT_STATEFUL = [
  'aws_db_instance',
  'aws_rds_cluster',
  'aws_rds_cluster_instance',
  'aws_dynamodb_table',
  'aws_ebs_volume',
  'aws_efs_file_system',
  'aws_elasticache_replication_group',
  'aws_redshift_cluster',
  'google_sql_database_instance',
  'azurerm_postgresql_*',
  'azurerm_mysql_*',
];

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 3,
  high: 2,
  medium: 1,
  low: 0,
  info: -1,
};

const FAIL_ON_RANK: Record<FailOn, number> = { critical: 3, high: 2, medium: 1 };

export const DESTRUCTIVE: Record<string, boolean> = {
  delete: true,
  replace_delete_before_create: true,
  replace_create_before_destroy: true,
};

export function classificationLabel(classification: ChangeClassification): string {
  switch (classification) {
    case 'replace_delete_before_create':
      return 'delete-before-create replacement';
    case 'replace_create_before_destroy':
      return 'create-before-destroy replacement';
    case 'no-op':
      return 'no-op';
    default:
      return classification;
  }
}

function escapeRegExp(text: string): string {
  let out = '';
  for (const char of text) {
    out += /[.*+?^${}()|[\]\\]/.test(char) ? `\\${char}` : char;
  }
  return out;
}

export function globRegex(pattern: string): RegExp {
  let source = '^';
  for (const char of pattern) source += char === '*' ? '.*' : escapeRegExp(char);
  return new RegExp(`${source}$`);
}

export function matchesGlob(pattern: string, value: string): boolean {
  return globRegex(pattern).test(value);
}

function stringList(value: unknown, field: string): string[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value)) throw new InputError(`Policy field "${field}" must be an array of strings`);
  if (value.length > 1000) throw new InputError(`Policy field "${field}" is limited to 1000 entries`);
  const out: string[] = [];
  for (const item of value) {
    if (typeof item !== 'string' || item.length === 0 || item.length > 256 || /[\x00-\x1f]/.test(item))
      throw new InputError(`Policy field "${field}" contains an invalid pattern`);
    out.push(item);
  }
  return out;
}

function budgetNumber(value: unknown, field: string, fallback: number): number {
  if (value === undefined) return fallback;
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0 || value > 100_000)
    throw new InputError(`Policy field "${field}" must be an integer between 0 and 100000`);
  return value;
}

function parseExpiry(value: unknown): number {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value < 1e11 ? value * 1000 : value;
  }
  if (typeof value === 'string' && value.length <= 64) {
    const parsed = Date.parse(value);
    if (Number.isFinite(parsed)) return parsed;
  }
  throw new InputError('Waiver expiresAt must be an ISO-8601 timestamp or epoch time');
}

function normalizeWaivers(raw: unknown): NormalizedWaiver[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw)) throw new InputError('Policy field "waivers" must be an array');
  if (raw.length > 1000) throw new InputError('Policy field "waivers" is limited to 1000 entries');
  const out: NormalizedWaiver[] = [];
  for (const item of raw) {
    if (!isRecord(item)) throw new InputError('Each waiver must be an object');
    if (typeof item.planDigest !== 'string') throw new InputError('Waiver planDigest must be a SHA-256 hex string');
    const digest = item.planDigest.replace(/^sha256:/i, '').toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(digest))
      throw new InputError('Waiver planDigest must be an exact SHA-256 hex digest (64 lowercase hex characters)');
    const expiresAt = parseExpiry(item.expiresAt);
    const waiver: NormalizedWaiver = {
      planDigest: digest,
      expiresAt,
      expiresAtIso: new Date(expiresAt).toISOString(),
    };
    if (typeof item.reason === 'string' && item.reason.trim()) {
      if (item.reason.length > 500) throw new InputError('Waiver reason exceeds 500 characters');
      waiver.reason = item.reason.trim();
    }
    if (typeof item.approvedBy === 'string' && item.approvedBy.trim()) {
      if (item.approvedBy.length > 120) throw new InputError('Waiver approvedBy exceeds 120 characters');
      waiver.approvedBy = item.approvedBy.trim();
    }
    out.push(waiver);
  }
  return out;
}

export function normalizePolicy(input?: unknown): NormalizedPolicy {
  const raw: PolicyInput = input === undefined ? {} : (input as PolicyInput);
  if (input !== undefined && !isRecord(input)) throw new InputError('Policy must be a JSON object');
  const budgetsRaw = raw.budgets;
  if (budgetsRaw !== undefined && !isRecord(budgetsRaw))
    throw new InputError('Policy field "budgets" must be an object');
  const maxDestroy = budgetNumber(budgetsRaw?.maxDestroy, 'budgets.maxDestroy', 0);
  const maxReplace = budgetNumber(budgetsRaw?.maxReplace, 'budgets.maxReplace', 0);
  const modules: Record<string, { maxDestroy: number; maxReplace: number }> = {};
  const modulesRaw = budgetsRaw?.modules;
  if (modulesRaw !== undefined) {
    if (!isRecord(modulesRaw)) throw new InputError('Policy field "budgets.modules" must be an object');
    for (const [pattern, budget] of Object.entries(modulesRaw)) {
      if (!pattern || pattern.length > 256) throw new InputError('Invalid module budget pattern');
      if (!isRecord(budget)) throw new InputError(`Module budget "${pattern}" must be an object`);
      modules[pattern] = {
        maxDestroy: budgetNumber(budget.maxDestroy, `budgets.modules.${pattern}.maxDestroy`, maxDestroy),
        maxReplace: budgetNumber(budget.maxReplace, `budgets.modules.${pattern}.maxReplace`, maxReplace),
      };
    }
  }
  const failOn = raw.failOn ?? 'high';
  if (failOn !== 'critical' && failOn !== 'high' && failOn !== 'medium')
    throw new InputError('Policy failOn must be critical, high or medium');
  const name =
    typeof raw.name === 'string' && raw.name.trim() && raw.name.length <= 120
      ? raw.name.trim()
      : 'default';
  const protectedPatterns = stringList(raw.protected, 'protected') ?? [...DEFAULT_PROTECTED];
  const statefulPatterns = stringList(raw.stateful, 'stateful') ?? [...DEFAULT_STATEFUL];
  return {
    name,
    protected: protectedPatterns,
    stateful: statefulPatterns,
    budgets: { maxDestroy, maxReplace, modules },
    failOn,
    waivers: normalizeWaivers(raw.waivers),
  };
}

function moduleMatches(pattern: string, module: string | null): boolean {
  const address = module ?? 'root';
  if (pattern === address || pattern === module) return true;
  if (pattern === 'root' && !module) return true;
  if (matchesGlob(pattern, address)) return true;
  if (!pattern.includes('*') && module && module.startsWith(`${pattern}.`)) return true;
  return false;
}

function matchesResource(pattern: string, regex: RegExp, change: StructuralChange): boolean {
  return regex.test(change.address) || regex.test(`.${change.address}`) || regex.test(change.type);
}

export interface PolicyEvaluation {
  findings: Finding[];
  policy: NormalizedPolicy;
  gate: GateSummary;
  waiver: ActiveWaiver | null;
}

export function evaluatePolicy(
  plan: NormalizedPlan,
  digest: string,
  rawPolicy: unknown,
  options: { now?: number; failOn?: FailOn } = {},
): PolicyEvaluation {
  const policy = normalizePolicy(rawPolicy);
  const now = options.now ?? Date.now();
  const failOn = options.failOn ?? policy.failOn;
  if (failOn !== 'critical' && failOn !== 'high' && failOn !== 'medium')
    throw new InputError('failOn must be critical, high or medium');

  const protectedRegex = policy.protected.map((pattern) => globRegex(pattern));
  const statefulRegex = policy.stateful.map((pattern) => globRegex(pattern));
  const findings: Finding[] = [];

  for (const change of plan.changes) {
    const destructive = DESTRUCTIVE[change.classification] === true;
    const isProtected =
      destructive &&
      policy.protected.some((pattern, index) => matchesResource(pattern, protectedRegex[index], change));
    if (isProtected) {
      findings.push({
        id: `protected-resource:${change.address}`,
        rule: 'protected-resource',
        severity: 'critical',
        message: `Protected resource ${change.address} (${change.type}) is scheduled for ${classificationLabel(change.classification)}.`,
        address: change.address,
        type: change.type,
        module: change.module,
        classification: change.classification,
      });
    }
    const isStateful = policy.stateful.some((_, index) => statefulRegex[index].test(change.type));
    if (isStateful && change.classification === 'replace_delete_before_create') {
      findings.push({
        id: `stateful-delete-before-create:${change.address}`,
        rule: 'stateful-delete-before-create',
        severity: 'critical',
        message: `Stateful resource ${change.address} (${change.type}) is planned for delete-before-create replacement, which can permanently destroy data.`,
        address: change.address,
        type: change.type,
        module: change.module,
        classification: change.classification,
      });
    } else if (isStateful && change.classification === 'delete') {
      findings.push({
        id: `stateful-delete:${change.address}`,
        rule: 'stateful-delete',
        severity: 'critical',
        message: `Stateful resource ${change.address} (${change.type}) is planned for deletion.`,
        address: change.address,
        type: change.type,
        module: change.module,
        classification: change.classification,
      });
    }
    if (change.classification === 'unknown') {
      findings.push({
        id: `unrecognized-action:${change.address}`,
        rule: 'unrecognized-action',
        severity: 'medium',
        message: `Unrecognized action sequence [${change.actions.join(', ')}] for ${change.address}.`,
        address: change.address,
        type: change.type,
        module: change.module,
        classification: change.classification,
      });
    }
  }

  const destroyCount = plan.changes.filter((change) => change.classification === 'delete').length;
  const replaceCount = plan.changes.filter(
    (change) =>
      change.classification === 'replace_delete_before_create' ||
      change.classification === 'replace_create_before_destroy',
  ).length;

  if (destroyCount > policy.budgets.maxDestroy) {
    findings.push({
      id: 'max-destroy-budget:global',
      rule: 'max-destroy-budget',
      severity: 'high',
      message: `Global destroy budget exceeded: ${destroyCount} delete(s) planned, budget allows ${policy.budgets.maxDestroy}.`,
    });
  }
  if (replaceCount > policy.budgets.maxReplace) {
    findings.push({
      id: 'max-replace-budget:global',
      rule: 'max-replace-budget',
      severity: 'high',
      message: `Global replace budget exceeded: ${replaceCount} replacement(s) planned, budget allows ${policy.budgets.maxReplace}.`,
    });
  }

  for (const pattern of Object.keys(policy.budgets.modules).sort()) {
    const budget = policy.budgets.modules[pattern];
    const inModule = plan.changes.filter((change) => moduleMatches(pattern, change.module));
    const destroys = inModule.filter((change) => change.classification === 'delete').length;
    const replaces = inModule.filter(
      (change) =>
        change.classification === 'replace_delete_before_create' ||
        change.classification === 'replace_create_before_destroy',
    ).length;
    if (destroys > budget.maxDestroy) {
      findings.push({
        id: `module-max-destroy-budget:${pattern}`,
        rule: 'module-max-destroy-budget',
        severity: 'high',
        message: `Module ${pattern} destroy budget exceeded: ${destroys} delete(s) planned, budget allows ${budget.maxDestroy}.`,
        module: pattern,
      });
    }
    if (replaces > budget.maxReplace) {
      findings.push({
        id: `module-max-replace-budget:${pattern}`,
        rule: 'module-max-replace-budget',
        severity: 'high',
        message: `Module ${pattern} replace budget exceeded: ${replaces} replacement(s) planned, budget allows ${budget.maxReplace}.`,
        module: pattern,
      });
    }
  }

  for (const entry of plan.drift) {
    if (entry.classification === 'no-op' || entry.actions.length === 0) continue;
    findings.push({
      id: `resource-drift:${entry.address}`,
      rule: 'resource-drift',
      severity: 'low',
      message: `Drift detected on ${entry.address} (${entry.type}): ${entry.actions.join(' then ')}.`,
      address: entry.address,
      type: entry.type,
      module: entry.module,
      classification: entry.classification,
    });
  }

  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const finding of findings) counts[finding.severity]++;

  const activeWaiver =
    policy.waivers
      .filter((waiver) => waiver.planDigest === digest && waiver.expiresAt > now)
      .sort((a, b) => b.expiresAt - a.expiresAt || b.planDigest.localeCompare(a.planDigest))[0] ?? null;
  const threshold = FAIL_ON_RANK[failOn];
  const blocking = activeWaiver
    ? 0
    : findings.filter((finding) => SEVERITY_RANK[finding.severity] >= threshold).length;
  const blocked = blocking > 0;
  const decision: GateSummary['decision'] = activeWaiver ? 'waived' : blocked ? 'blocked' : 'pass';
  const waiver: ActiveWaiver | null = activeWaiver
    ? {
        planDigest: activeWaiver.planDigest,
        expiresAt: activeWaiver.expiresAtIso,
        ...(activeWaiver.reason ? { reason: activeWaiver.reason } : {}),
        ...(activeWaiver.approvedBy ? { approvedBy: activeWaiver.approvedBy } : {}),
      }
    : null;

  return {
    findings,
    policy,
    gate: { blocked, decision, failOn, counts, blocking },
    waiver,
  };
}
