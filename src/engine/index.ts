import { formatMarkdown } from './export';
import { computePlanDigest, normalizePlan } from './parse';
import { DESTRUCTIVE, evaluatePolicy } from './policy';
import { renderBlastRadiusSvg } from './svg';
import { VERSION, type Analysis, type AnalysisBase, type FailOn, type PlanSummary } from './types';

export * from './types';
export * from './parse';
export * from './policy';
export * from './export';
export * from './svg';

export interface AnalyzeOptions {
  now?: number;
  failOn?: FailOn;
}

export function analyzePlan(plan: unknown, policyInput?: unknown, options: AnalyzeOptions = {}): Analysis {
  const normalized = normalizePlan(plan);
  const digest = computePlanDigest(normalized);
  const evaluation = evaluatePolicy(normalized, digest, policyInput, {
    now: options.now,
    failOn: options.failOn,
  });

  const destructive = normalized.changes.filter((change) => DESTRUCTIVE[change.classification] === true);
  const count = (classification: string) =>
    normalized.changes.filter((change) => change.classification === classification).length;
  const deleteCount = count('delete');
  const replaceDeleteBeforeCreate = count('replace_delete_before_create');
  const replaceCreateBeforeDestroy = count('replace_create_before_destroy');
  const summary: PlanSummary = {
    total: normalized.changes.length,
    create: count('create'),
    update: count('update'),
    delete: deleteCount,
    replace: replaceDeleteBeforeCreate + replaceCreateBeforeDestroy,
    replaceDeleteBeforeCreate,
    replaceCreateBeforeDestroy,
    noOp: count('no-op'),
    read: count('read'),
    unknown: count('unknown'),
    destructive: destructive.length,
    drift: normalized.drift.length,
    outputs: normalized.outputs.length,
  };

  const base: AnalysisBase = {
    product: 'planbrake',
    version: VERSION,
    plan: {
      formatVersion: normalized.formatVersion,
      terraformVersion: normalized.terraformVersion,
      digest,
    },
    summary,
    changes: normalized.changes,
    destructive,
    drift: normalized.drift,
    outputs: normalized.outputs,
    configuration: normalized.configuration,
    findings: evaluation.findings,
    policy: {
      name: evaluation.policy.name,
      failOn: evaluation.gate.failOn,
      protected: evaluation.policy.protected,
      stateful: evaluation.policy.stateful,
      budgets: evaluation.policy.budgets,
    },
    gate: evaluation.gate,
    waiver: evaluation.waiver,
  };

  return { ...base, svg: renderBlastRadiusSvg(base) };
}

/** Convenience for callers that only need a deterministic PR comment. */
export function analyzeToMarkdown(plan: unknown, policyInput?: unknown, options: AnalyzeOptions = {}): string {
  return formatMarkdown(analyzePlan(plan, policyInput, options));
}

