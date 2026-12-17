import { describe, expect, test } from 'bun:test';
import {
  analyzePlan,
  buildDemoPlan,
  classifyActions,
  computePlanDigest,
  formatGithub,
  formatJson,
  formatMarkdown,
  formatSarif,
  formatSvg,
  formatText,
  normalizePlan,
  renderBlastRadiusSvg,
} from '../src/engine/index';
import { sha256Hex } from '../src/engine/sha256';
const escapeJsonLd = (v: unknown) => JSON.stringify(v).replaceAll('<', '\\u003c');

const SECRET = 'SUPER_SECRET_VALUE_NEVER_SHOW_123';
const NOW = Date.parse('2026-06-01T12:00:00Z');

function makeChange(
  address: string,
  type: string,
  actions: string[],
  options: {
    module?: string;
    replacePaths?: (string | number)[][];
    actionReason?: string;
    before?: unknown;
    after?: unknown;
  } = {},
) {
  return {
    address,
    mode: 'managed',
    type,
    name: address.split('.').pop()!,
    provider_name: 'registry.terraform.io/hashicorp/aws',
    ...(options.module ? { module_address: options.module } : {}),
    ...(options.actionReason ? { action_reason: options.actionReason } : {}),
    change: {
      actions,
      before: options.before ?? { password: SECRET, count: 1 },
      after: options.after ?? { password: SECRET, count: 2 },
      after_unknown: {},
      before_sensitive: { password: true },
      after_sensitive: { password: true },
      sensitive_values: { password: SECRET },
      replace_paths: options.replacePaths ?? [],
    },
  };
}

function makePlan(changes: unknown[], extra: Record<string, unknown> = {}) {
  return {
    format_version: '1.2',
    terraform_version: '1.9.8',
    resource_changes: changes,
    ...extra,
  };
}

describe('sha256', () => {
  test('matches standard vectors', () => {
    expect(sha256Hex('')).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    expect(sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });
});

describe('classification', () => {
  test('maps every Terraform action sequence', () => {
    expect(classifyActions(['create'])).toBe('create');
    expect(classifyActions(['update'])).toBe('update');
    expect(classifyActions(['delete'])).toBe('delete');
    expect(classifyActions(['delete', 'create'])).toBe('replace_delete_before_create');
    expect(classifyActions(['create', 'delete'])).toBe('replace_create_before_destroy');
    expect(classifyActions(['no-op'])).toBe('no-op');
    expect(classifyActions(['read'])).toBe('read');
    expect(classifyActions(['delete', 'delete'])).toBe('unknown');
    expect(classifyActions(['forget'])).toBe('unknown');
  });

  test('classifies a multi-resource plan and preserves replace order and paths', () => {
    const analysis = analyzePlan(
      makePlan([
        makeChange('aws_instance.a', 'aws_instance', ['create']),
        makeChange('aws_instance.b', 'aws_instance', ['update']),
        makeChange('aws_instance.c', 'aws_instance', ['delete']),
        makeChange('aws_instance.d', 'aws_instance', ['delete', 'create'], {
          replacePaths: [['ami'], ['user_data', 0]],
          actionReason: 'replace_because_cannot_update',
        }),
        makeChange('aws_instance.e', 'aws_instance', ['create', 'delete'], {
          replacePaths: [['availability_zone']],
        }),
        makeChange('aws_instance.f', 'aws_instance', ['no-op']),
        makeChange('data.aws_ami.ubuntu', 'aws_ami', ['read']),
      ]),
      { protected: [], stateful: [], budgets: { maxDestroy: 5, maxReplace: 5 } },
      { now: NOW },
    );
    expect(analysis.summary).toMatchObject({
      total: 7,
      create: 1,
      update: 1,
      delete: 1,
      replace: 2,
      replaceDeleteBeforeCreate: 1,
      replaceCreateBeforeDestroy: 1,
      noOp: 1,
      read: 1,
      destructive: 3,
    });
    const byAddress = new Map(analysis.changes.map((c) => [c.address, c]));
    expect(byAddress.get('aws_instance.d')!.classification).toBe('replace_delete_before_create');
    expect(byAddress.get('aws_instance.d')!.replacePaths).toEqual([['ami'], ['user_data', 0]]);
    expect(byAddress.get('aws_instance.d')!.actionReason).toBe('replace_because_cannot_update');
    expect(byAddress.get('aws_instance.e')!.classification).toBe('replace_create_before_destroy');
    expect(analysis.gate.decision).toBe('pass');
  });

  test('unknown actions produce a medium finding but do not block on critical threshold', () => {
    const analysis = analyzePlan(
      makePlan([makeChange('aws_instance.weird', 'aws_instance', ['delete', 'delete'])]),
      {},
      { failOn: 'critical', now: NOW },
    );
    expect(analysis.findings.some((f) => f.rule === 'unrecognized-action' && f.severity === 'medium')).toBe(
      true,
    );
    expect(analysis.gate.decision).toBe('pass');
  });
});

describe('redaction', () => {
  test('secret attribute and output values never appear in any output', () => {
    const analysis = analyzePlan(
      makePlan(
        [
          makeChange('module.data.aws_db_instance.primary', 'aws_db_instance', ['delete', 'create'], {
            module: 'module.data',
            replacePaths: [['identifier']],
          }),
        ],
        {
          output_changes: {
            db_password: {
              actions: ['update'],
              before: SECRET,
              after: SECRET,
              after_sensitive: true,
              sensitive_values: SECRET,
            },
          },
          configuration: {
            provider_config: { aws: { secret_key: SECRET } },
            root_module: {
              resources: [{ address: 'aws_db_instance.primary', values: { password: SECRET } }],
              module_calls: {},
            },
          },
        },
      ),
      {},
      { now: NOW },
    );
    const outputs = [
      JSON.stringify(analysis),
      formatText(analysis),
      formatMarkdown(analysis),
      formatSarif(analysis),
      formatGithub(analysis),
      formatJson(analysis),
      formatSvg(analysis),
      analysis.svg,
    ];
    for (const output of outputs) {
      expect(output).not.toContain(SECRET);
    }
    expect(analysis.outputs).toEqual([
      { address: 'output.db_password', actions: ['update'], classification: 'update' },
    ]);
    expect(analysis.configuration.providers).toEqual(['aws']);
    expect(analysis.configuration.resourceCount).toBe(1);
  });

  test('digest is deterministic and ignores attribute values but changes with structure', () => {
    const demo = buildDemoPlan();
    const first = analyzePlan(demo, {}, { now: NOW });
    const second = analyzePlan(buildDemoPlan(), {}, { now: NOW });
    expect(first.plan.digest).toBe(second.plan.digest);
    expect(first.plan.digest).toMatch(/^[a-f0-9]{64}$/);
    expect(first.svg).toBe(second.svg);

    const cloned = JSON.parse(JSON.stringify(demo));
    for (const change of cloned.resource_changes) {
      change.change.before = { changed_secret: 'A_DIFFERENT_VALUE' };
      change.change.after = { changed_secret: 'ANOTHER_DIFFERENT_VALUE' };
    }
    const valuesChanged = analyzePlan(cloned, {}, { now: NOW });
    expect(valuesChanged.plan.digest).toBe(first.plan.digest);

    const reordered = JSON.parse(JSON.stringify(demo));
    reordered.resource_changes.reverse();
    const reorderedAnalysis = analyzePlan(reordered, {}, { now: NOW });
    expect(reorderedAnalysis.plan.digest).toBe(first.plan.digest);

    const structural = JSON.parse(JSON.stringify(demo));
    structural.resource_changes.find((c: { address: string }) => c.address === 'module.data.aws_db_instance.primary').change.replace_paths.push(['engine_version']);
    const structuralAnalysis = analyzePlan(structural, {}, { now: NOW });
    expect(structuralAnalysis.plan.digest).not.toBe(first.plan.digest);
  });
});

describe('demo plan', () => {
  test('has 62 benign updates and 1 protected RDS delete-before-create replacement', () => {
    const analysis = analyzePlan(buildDemoPlan(), {}, { now: NOW });
    expect(analysis.summary).toMatchObject({
      total: 63,
      update: 62,
      replace: 1,
      replaceDeleteBeforeCreate: 1,
      replaceCreateBeforeDestroy: 0,
      delete: 0,
      destructive: 1,
    });
    expect(analysis.destructive).toHaveLength(1);
    const rds = analysis.destructive[0];
    expect(rds.address).toBe('module.data.aws_db_instance.primary');
    expect(rds.type).toBe('aws_db_instance');
    expect(rds.actions).toEqual(['delete', 'create']);
    expect(rds.replacePaths).toEqual([['identifier'], ['storage_encrypted']]);
    expect(rds.actionReason).toBe('replace_because_cannot_update');
    expect(analysis.gate.decision).toBe('blocked');
    expect(analysis.gate.blocked).toBe(true);
    const rules = analysis.findings.map((f) => `${f.rule}:${f.severity}`);
    expect(rules).toContain('protected-resource:critical');
    expect(rules).toContain('stateful-delete-before-create:critical');
    expect(rules).toContain('max-replace-budget:high');
    const text = formatMarkdown(analysis);
    expect(text).toContain('delete-before-create');
    expect(text).toContain('BLOCKED');
    expect(text).toContain(analysis.plan.digest);
    expect(text).not.toContain('DEMO_SECRET_SHOULD_NOT_LEAK');
  });
});

describe('policy evaluation', () => {
  test('protected globs match root and module addresses plus types', () => {
    const analysis = analyzePlan(
      makePlan([
        makeChange('aws_db_instance.root_db', 'aws_db_instance', ['delete']),
        makeChange('module.data.aws_db_instance.primary', 'aws_db_instance', ['delete', 'create'], {
          module: 'module.data',
        }),
        makeChange('module.critical.aws_instance.special', 'aws_instance', ['delete'], {
          module: 'module.critical',
        }),
        makeChange('aws_s3_bucket.logs', 'aws_s3_bucket', ['delete']),
      ]),
      { protected: ['*.aws_db_instance.*', '*.aws_s3_bucket.*', 'module.critical.*'] },
      { now: NOW },
    );
    const protectedAddresses = analysis.findings
      .filter((f) => f.rule === 'protected-resource')
      .map((f) => f.address)
      .sort();
    expect(protectedAddresses).toEqual([
      'aws_db_instance.root_db',
      'aws_s3_bucket.logs',
      'module.critical.aws_instance.special',
      'module.data.aws_db_instance.primary',
    ]);
    expect(analysis.gate.decision).toBe('blocked');
  });

  test('forbids delete-before-create on stateful types even when unprotected', () => {
    const analysis = analyzePlan(
      makePlan([
        makeChange('aws_db_instance.db', 'aws_db_instance', ['delete', 'create']),
        makeChange('aws_db_instance.gone', 'aws_db_instance', ['delete']),
        makeChange('aws_db_instance.safer', 'aws_db_instance', ['create', 'delete']),
      ]),
      { protected: [], stateful: ['aws_db_instance'], budgets: { maxDestroy: 5, maxReplace: 5 } },
      { now: NOW },
    );
    const rules = analysis.findings.map((f) => `${f.rule}:${f.address}`);
    expect(rules).toContain('stateful-delete-before-create:aws_db_instance.db');
    expect(rules).toContain('stateful-delete:aws_db_instance.gone');
    expect(rules).not.toContain('stateful-delete-before-create:aws_db_instance.safer');
    expect(analysis.gate.counts.critical).toBe(2);
  });

  test('enforces global and per-module destroy/replace budgets', () => {
    const analysis = analyzePlan(
      makePlan([
        makeChange('module.data.aws_db_instance.one', 'aws_db_instance', ['delete', 'create'], { module: 'module.data' }),
        makeChange('module.data.aws_db_instance.two', 'aws_db_instance', ['delete'], { module: 'module.data' }),
        makeChange('module.app.aws_instance.one', 'aws_instance', ['delete'], { module: 'module.app' }),
        makeChange('module.app.aws_instance.two', 'aws_instance', ['delete', 'create'], { module: 'module.app' }),
      ]),
      {
        protected: [],
        stateful: [],
        budgets: {
          maxDestroy: 1,
          maxReplace: 0,
          modules: {
            'module.data': { maxDestroy: 0, maxReplace: 0 },
            'module.app': { maxDestroy: 2, maxReplace: 1 },
          },
        },
      },
      { now: NOW },
    );
    const byRule = new Map(analysis.findings.map((f) => [`${f.rule}:${f.id}`, f]));
    expect(byRule.has('max-destroy-budget:max-destroy-budget:global')).toBe(true);
    expect(byRule.has('max-replace-budget:max-replace-budget:global')).toBe(true);
    expect(byRule.has('module-max-destroy-budget:module-max-destroy-budget:module.data')).toBe(true);
    expect(byRule.has('module-max-replace-budget:module-max-replace-budget:module.data')).toBe(true);
    expect(byRule.has('module-max-destroy-budget:module-max-destroy-budget:module.app')).toBe(false);
    expect(byRule.has('module-max-replace-budget:module-max-replace-budget:module.app')).toBe(false);
    expect(analysis.findings.filter((f) => f.rule.includes('budget')).every((f) => f.severity === 'high')).toBe(
      true,
    );
  });

  test('budgets pass when counts are within limits', () => {
    const analysis = analyzePlan(
      makePlan([
        makeChange('module.data.aws_instance.a', 'aws_instance', ['delete']),
        makeChange('module.data.aws_instance.b', 'aws_instance', ['delete', 'create']),
      ]),
      {
        protected: [],
        stateful: [],
        budgets: { maxDestroy: 1, maxReplace: 1, modules: { 'module.data': { maxDestroy: 1, maxReplace: 1 } } },
      },
      { now: NOW },
    );
    expect(analysis.findings).toEqual([]);
    expect(analysis.gate.decision).toBe('pass');
  });

  test('reports resource drift as low severity without blocking', () => {
    const analysis = analyzePlan(
      makePlan([makeChange('aws_instance.a', 'aws_instance', ['no-op'])], {
        resource_drift: [makeChange('aws_instance.drifted', 'aws_instance', ['delete'])],
      }),
      { protected: [], stateful: [], budgets: { maxDestroy: 5, maxReplace: 5 } },
      { now: NOW },
    );
    expect(analysis.drift).toHaveLength(1);
    expect(analysis.findings).toHaveLength(1);
    expect(analysis.findings[0].rule).toBe('resource-drift');
    expect(analysis.findings[0].severity).toBe('low');
    expect(analysis.gate.decision).toBe('pass');
  });

  test('fail-on threshold changes gate decision', () => {
    const plan = makePlan([makeChange('aws_instance.a', 'aws_instance', ['delete'])]);
    const policy = { protected: [], stateful: [], budgets: { maxDestroy: 0, maxReplace: 0 } };
    const high = analyzePlan(plan, policy, { now: NOW });
    expect(high.gate.decision).toBe('blocked');
    expect(high.findings.map((f) => f.severity)).toEqual(['high']);
    const critical = analyzePlan(plan, policy, { failOn: 'critical', now: NOW });
    expect(critical.gate.decision).toBe('pass');
    expect(critical.gate.failOn).toBe('critical');
  });
});

describe('plan-digest waivers', () => {
  test('requires exact digest and future expiry', () => {
    const demo = buildDemoPlan();
    const baseline = analyzePlan(demo, {}, { now: NOW });
    const digest = baseline.plan.digest;
    const activePolicy = {
      waivers: [
        {
          planDigest: digest,
          expiresAt: new Date(NOW + 3600_000).toISOString(),
          reason: 'approved window',
          approvedBy: 'oncall@example.com',
        },
      ],
    };
    const waived = analyzePlan(demo, activePolicy, { now: NOW });
    expect(waived.gate.decision).toBe('waived');
    expect(waived.gate.blocked).toBe(false);
    expect(waived.waiver).toMatchObject({
      planDigest: digest,
      reason: 'approved window',
      approvedBy: 'oncall@example.com',
    });

    const wrongDigest = analyzePlan(
      demo,
      { waivers: [{ planDigest: '0'.repeat(64), expiresAt: NOW + 3600_000 }] },
      { now: NOW },
    );
    expect(wrongDigest.gate.decision).toBe('blocked');
    expect(wrongDigest.waiver).toBeNull();

    const expiredByClock = analyzePlan(demo, activePolicy, { now: NOW + 3600_001 });
    expect(expiredByClock.gate.decision).toBe('blocked');
    expect(expiredByClock.waiver).toBeNull();

    const expiredByPolicy = analyzePlan(
      demo,
      { waivers: [{ planDigest: `sha256:${digest}`, expiresAt: NOW - 1 }] },
      { now: NOW },
    );
    expect(expiredByPolicy.gate.decision).toBe('blocked');

    const prefixed = analyzePlan(
      demo,
      { waivers: [{ planDigest: `sha256:${digest}`, expiresAt: NOW + 60_000 }] },
      { now: NOW },
    );
    expect(prefixed.gate.decision).toBe('waived');
  });
});

describe('export formats', () => {
  test('SARIF 2.1.0 is valid and carries rule metadata and digest', () => {
    const analysis = analyzePlan(buildDemoPlan(), {}, { now: NOW });
    const sarif = JSON.parse(formatSarif(analysis));
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.$schema).toContain('sarif-2.1.0');
    expect(sarif.runs).toHaveLength(1);
    expect(sarif.runs[0].tool.driver.name).toBe('PlanBrake');
    expect(sarif.runs[0].properties.planDigest).toBe(analysis.plan.digest);
    expect(sarif.runs[0].results).toHaveLength(analysis.findings.length);
    const protectedResult = sarif.runs[0].results.find(
      (r: { ruleId: string }) => r.ruleId === 'protected-resource',
    );
    expect(protectedResult.level).toBe('error');
    expect(protectedResult.locations[0].physicalLocation.artifactLocation.uri).toBe('terraform-plan.json');
    expect(sarif.runs[0].tool.driver.rules.some((r: { id: string }) => r.id === 'protected-resource')).toBe(true);
  });

  test('GitHub annotations map severities and escape workflow-command characters', () => {
    const analysis = analyzePlan(
      makePlan([
        makeChange('aws_db_instance.weird:name,with%percent', 'aws_db_instance', ['delete', 'create'], {
          actionReason: 'reason\nwith-newline',
        }),
      ]),
      {},
      { now: NOW },
    );
    const github = formatGithub(analysis);
    const lines = github.trim().split('\n');
    expect(lines[0].startsWith('::error file=terraform-plan.json,title=PlanBrake gate%3A BLOCKED::')).toBe(true);
    expect(lines.some((line) => line.includes('PlanBrake protected-resource (critical)'))).toBe(true);
    const findingLine = lines.find((line) => line.includes('protected-resource (critical)'))!;
    expect(findingLine).toContain('%3A');
    expect(findingLine).toContain('%2C');
    expect(findingLine).toContain('%25');
    expect(findingLine).not.toContain('\n');
  });

  test('SVG and Markdown escape XSS payloads in addresses', () => {
    const address = 'aws_db_instance.<script>alert("x")</script>';
    const analysis = analyzePlan(
      makePlan([makeChange(address, '<img src=x onerror=alert(1)>', ['delete'])]),
      { protected: ['*'] },
      { now: NOW },
    );
    const svg = renderBlastRadiusSvg(analysis);
    expect(svg).toContain('&lt;script&gt;');
    expect(svg).not.toContain('<script>');
    expect(svg).not.toContain('<img');
    expect(svg).toContain('&lt;img src=x onerror=alert(1)&gt;');
    const md = formatMarkdown(analysis);
    expect(md).not.toContain('<script>');
    expect(md).toContain('&lt;script&gt;');
    const html = escapeJsonLd({ title: '</script><script>alert(1)</script>' });
    expect(html).not.toContain('<');
    expect(html).toContain('\\u003c/script');
    expect(JSON.parse(html).title).toBe('</script><script>alert(1)</script>');
  });
});

describe('input validation', () => {
  test('rejects non-plan inputs and malformed changes without echoing values', () => {
    expect(() => normalizePlan(null)).toThrow(/JSON object/);
    expect(() => normalizePlan({ hello: SECRET })).toThrow(/Missing Terraform plan fields/);
    expect(() =>
      normalizePlan({ format_version: '1.2', resource_changes: [{ address: 'aws_instance.a' }] }),
    ).toThrow(/missing change/);
    try {
      normalizePlan({
        format_version: '1.2',
        resource_changes: [{ address: 'x', change: { actions: ['bad action'] } }],
      });
    } catch (error) {
      expect(String(error)).not.toContain(SECRET);
    }
    expect(() => analyzePlan(buildDemoPlan(), { failOn: 'low' })).toThrow(/failOn/);
    expect(() =>
      analyzePlan(buildDemoPlan(), { waivers: [{ planDigest: 'short', expiresAt: NOW }] }),
    ).toThrow(/planDigest/);
  });

  test('computePlanDigest matches analyzePlan digest', () => {
    const normalized = normalizePlan(buildDemoPlan());
    const digest = computePlanDigest(normalized);
    const analysis = analyzePlan(buildDemoPlan(), {}, { now: NOW });
    expect(digest).toBe(analysis.plan.digest);
  });
});
