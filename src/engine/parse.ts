import { isRecord } from './guards';
import { sha256Hex } from './sha256';
import {
  InputError,
  type ChangeClassification,
  type ConfigurationSummary,
  type OutputChange,
  type StructuralChange,
} from './types';

export interface NormalizedPlan {
  formatVersion: string;
  terraformVersion: string;
  changes: StructuralChange[];
  drift: StructuralChange[];
  outputs: OutputChange[];
  configuration: ConfigurationSummary;
}

export function classifyActions(actions: string[]): ChangeClassification {
  if (actions.length === 1) {
    switch (actions[0]) {
      case 'create':
        return 'create';
      case 'update':
        return 'update';
      case 'delete':
        return 'delete';
      case 'no-op':
        return 'no-op';
      case 'read':
        return 'read';
    }
  }
  if (actions.length === 2) {
    if (actions[0] === 'delete' && actions[1] === 'create') return 'replace_delete_before_create';
    if (actions[0] === 'create' && actions[1] === 'delete') return 'replace_create_before_destroy';
  }
  return 'unknown';
}

function normalizeActions(raw: unknown, address: string): string[] {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > 4)
    throw new InputError(`Invalid actions for ${address}`);
  const actions: string[] = [];
  for (const action of raw) {
    if (typeof action !== 'string' || !/^[a-z][a-z0-9_-]{0,31}$/.test(action))
      throw new InputError(`Invalid action value for ${address}`);
    actions.push(action);
  }
  return actions;
}

function normalizeReplacePaths(raw: unknown): (string | number)[][] {
  if (!Array.isArray(raw)) return [];
  const paths: (string | number)[][] = [];
  for (const entry of raw.slice(0, 64)) {
    if (!Array.isArray(entry)) continue;
    const path: (string | number)[] = [];
    for (const part of entry.slice(0, 32)) {
      if (typeof part === 'string' && part.length <= 128) path.push(part);
      else if (typeof part === 'number' && Number.isSafeInteger(part)) path.push(part);
    }
    if (path.length) paths.push(path);
  }
  return paths;
}

function boundedString(value: unknown, max: number): string | undefined {
  return typeof value === 'string' && value.length > 0 && value.length <= max ? value : undefined;
}

/**
 * Extracts strictly structural metadata from a resource_changes or resource_drift entry.
 * `before`, `after`, `after_unknown`, `before_sensitive`, `after_sensitive` and
 * `sensitive_values` are intentionally never read.
 */
function extractStructuralChange(entry: unknown, label: string): StructuralChange {
  if (!isRecord(entry)) throw new InputError(`Invalid ${label}: expected an object`);
  const address = boundedString(entry.address, 1024);
  if (!address || !address.trim()) throw new InputError(`Invalid ${label}: missing address`);
  const change = entry.change;
  if (!isRecord(change)) throw new InputError(`Invalid ${label} at ${address}: missing change`);
  const actions = normalizeActions(change.actions, address);
  const type = boundedString(entry.type, 256) ?? 'unknown';
  const name = boundedString(entry.name, 256) ?? address.split('.').pop() ?? 'unknown';
  const provider = boundedString(entry.provider_name, 256) ?? '';
  const module = boundedString(entry.module_address, 512) ?? null;
  const mode = boundedString(entry.mode, 32) ?? 'managed';
  const actionReason = boundedString(entry.action_reason, 128) ?? boundedString(change.action_reason, 128);
  const replacePaths = normalizeReplacePaths(change.replace_paths ?? entry.replace_paths);
  const index =
    typeof entry.index === 'string' || typeof entry.index === 'number' ? entry.index : null;
  const result: StructuralChange = {
    address,
    type,
    name,
    provider,
    module,
    mode,
    actions,
    classification: classifyActions(actions),
    replacePaths,
    index,
  };
  if (actionReason) result.actionReason = actionReason;
  return result;
}

function extractOutputs(raw: unknown): OutputChange[] {
  if (!isRecord(raw)) return [];
  const outputs: OutputChange[] = [];
  for (const [name, value] of Object.entries(raw)) {
    if (!isRecord(value) || !Array.isArray(value.actions) || name.length > 512) continue;
    // Only ordered actions are read; output values are never touched.
    const actions: string[] = [];
    for (const action of value.actions.slice(0, 4)) {
      if (typeof action !== 'string' || !/^[a-z][a-z0-9_-]{0,31}$/.test(action)) continue;
      actions.push(action);
    }
    if (!actions.length) continue;
    outputs.push({
      address: `output.${name}`,
      actions,
      classification: classifyActions(actions),
    });
  }
  return outputs.sort((a, b) => (a.address < b.address ? -1 : a.address > b.address ? 1 : 0));
}

function summarizeConfiguration(raw: unknown): ConfigurationSummary {
  if (!isRecord(raw)) return { providers: [], resourceCount: 0 };
  const providers: string[] = [];
  if (isRecord(raw.provider_config)) {
    for (const key of Object.keys(raw.provider_config)) {
      if (key.length > 0 && key.length <= 128) providers.push(key);
    }
  }
  providers.sort();
  let resourceCount = 0;
  const walk = (mod: unknown, depth: number) => {
    if (!isRecord(mod) || depth > 16) return;
    if (Array.isArray(mod.resources)) resourceCount += Math.min(mod.resources.length, 100_000);
    if (isRecord(mod.module_calls)) {
      for (const call of Object.values(mod.module_calls)) {
        if (isRecord(call)) walk(call.module, depth + 1);
      }
    }
  };
  walk(raw.root_module, 0);
  return { providers: providers.slice(0, 100), resourceCount };
}

export function normalizePlan(raw: unknown): NormalizedPlan {
  if (!isRecord(raw)) throw new InputError('Plan must be a JSON object from `terraform show -json`');
  if (raw.format_version === undefined && raw.resource_changes === undefined)
    throw new InputError(
      'Missing Terraform plan fields (format_version / resource_changes). Produce input with `terraform show -json tfplan`.',
    );
  const formatVersion = boundedString(raw.format_version, 32) ?? '';
  const terraformVersion = boundedString(raw.terraform_version, 64) ?? '';

  const changes: StructuralChange[] = [];
  if (raw.resource_changes !== undefined) {
    if (!Array.isArray(raw.resource_changes)) throw new InputError('resource_changes must be an array');
    if (raw.resource_changes.length > 50_000)
      throw new InputError('Plan contains too many resource changes (limit 50000)');
    for (const entry of raw.resource_changes) changes.push(extractStructuralChange(entry, 'resource change'));
  }
  changes.sort((a, b) =>
    a.address < b.address
      ? -1
      : a.address > b.address
        ? 1
        : JSON.stringify(a.actions).localeCompare(JSON.stringify(b.actions)),
  );

  const drift: StructuralChange[] = [];
  if (raw.resource_drift !== undefined) {
    if (!Array.isArray(raw.resource_drift)) throw new InputError('resource_drift must be an array');
    if (raw.resource_drift.length > 50_000) throw new InputError('Plan contains too many drift entries');
    for (const entry of raw.resource_drift) drift.push(extractStructuralChange(entry, 'drift entry'));
  }
  drift.sort((a, b) => (a.address < b.address ? -1 : a.address > b.address ? 1 : 0));

  return {
    formatVersion,
    terraformVersion,
    changes,
    drift,
    outputs: extractOutputs(raw.output_changes),
    configuration: summarizeConfiguration(raw.configuration),
  };
}

function digestChange(change: StructuralChange) {
  return {
    address: change.address,
    type: change.type,
    name: change.name,
    provider: change.provider,
    module: change.module,
    mode: change.mode,
    actions: change.actions,
    classification: change.classification,
    actionReason: change.actionReason ?? null,
    replacePaths: change.replacePaths,
    index: change.index ?? null,
  };
}

/** Deterministic SHA-256 over the redacted structural plan (sorted; values excluded). */
export function computePlanDigest(plan: NormalizedPlan): string {
  const payload = {
    formatVersion: plan.formatVersion,
    resourceChanges: plan.changes.map(digestChange),
    resourceDrift: plan.drift.map(digestChange),
    outputChanges: plan.outputs.map((output) => ({
      address: output.address,
      actions: output.actions,
      classification: output.classification,
    })),
  };
  return sha256Hex(JSON.stringify(payload));
}

const DEMO_SECRET = 'DEMO_SECRET_SHOULD_NOT_LEAK';

export function buildDemoPlan(): Record<string, unknown> {
  const benignTypes = [
    'aws_instance',
    'aws_security_group',
    'aws_cloudwatch_metric_alarm',
    'aws_ssm_parameter',
    'aws_iam_role_policy',
    'aws_lambda_function',
    'aws_route53_record',
  ];
  const modules: (string | null)[] = [null, 'module.network', 'module.app'];
  const resourceChanges: Record<string, unknown>[] = [];
  for (let i = 1; i <= 62; i++) {
    const type = benignTypes[(i - 1) % benignTypes.length];
    const module = modules[(i - 1) % modules.length];
    const name = `demo_${String(i).padStart(2, '0')}`;
    const address = `${module ? `${module}.` : ''}${type}.${name}`;
    const sensitive = i % 5 === 0;
    resourceChanges.push({
      address,
      mode: 'managed',
      type,
      name,
      provider_name: 'registry.terraform.io/hashicorp/aws',
      module_address: module ?? undefined,
      change: {
        actions: ['update'],
        before: { tags: { Environment: 'prod', Revision: `v${i}` }, password: DEMO_SECRET },
        after: { tags: { Environment: 'prod', Revision: `v${i + 1}` }, password: DEMO_SECRET },
        after_unknown: {},
        before_sensitive: { password: true },
        after_sensitive: { password: true },
        replace_paths: [],
        ...(sensitive ? { sensitive_values: { password: DEMO_SECRET } } : {}),
      },
    });
  }
  resourceChanges.push({
    address: 'module.data.aws_db_instance.primary',
    mode: 'managed',
    type: 'aws_db_instance',
    name: 'primary',
    provider_name: 'registry.terraform.io/hashicorp/aws',
    module_address: 'module.data',
    action_reason: 'replace_because_cannot_update',
    change: {
      actions: ['delete', 'create'],
      before: {
        identifier: 'prod-orders-v1',
        storage_encrypted: false,
        password: DEMO_SECRET,
      },
      after: {
        identifier: 'prod-orders-v2',
        storage_encrypted: true,
        password: DEMO_SECRET,
      },
      after_unknown: {},
      before_sensitive: { password: true },
      after_sensitive: { password: true },
      replace_paths: [['identifier'], ['storage_encrypted']],
    },
  });
  return {
    format_version: '1.2',
    terraform_version: '1.9.8',
    resource_changes: resourceChanges,
    resource_drift: [
      {
        address: 'module.network.aws_security_group.demo_02',
        mode: 'managed',
        type: 'aws_security_group',
        name: 'demo_02',
        provider_name: 'registry.terraform.io/hashicorp/aws',
        module_address: 'module.network',
        change: {
          actions: ['update'],
          before: { description: 'managed' },
          after: { description: 'drifted' },
          after_unknown: {},
        },
      },
    ],
    output_changes: {
      db_endpoint: {
        actions: ['update'],
        before: DEMO_SECRET,
        after: DEMO_SECRET,
        after_sensitive: true,
      },
    },
    configuration: {
      provider_config: { aws: {} },
      root_module: {
        resources: [
          { address: 'aws_instance.demo_01', mode: 'managed', type: 'aws_instance', name: 'demo_01' },
        ],
        module_calls: {
          network: { module: { resources: [] } },
          app: { module: { resources: [] } },
          data: {
            module: {
              resources: [
                {
                  address: 'aws_db_instance.primary',
                  mode: 'managed',
                  type: 'aws_db_instance',
                  name: 'primary',
                },
              ],
            },
          },
        },
      },
    },
  };
}
