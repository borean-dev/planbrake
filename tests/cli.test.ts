import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyzePlan, buildDemoPlan } from '../src/engine/index';

const cliPath = join(import.meta.dir, '..', 'src', 'cli.ts');
const SECRET = 'CLI_SECRET_VALUE_SHOULD_NOT_LEAK';
let dir = '';

async function run(args: string[]) {
  const proc = Bun.spawn(['bun', cliPath, ...args], {
    stdin: 'ignore',
    stdout: 'pipe',
    stderr: 'pipe',
  });
  const [stdout, stderr, code] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]);
  return { stdout, stderr, code };
}

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'planbrake-cli-'));
  writeFileSync(join(dir, 'demo.json'), JSON.stringify(buildDemoPlan()));
  writeFileSync(
    join(dir, 'update.json'),
    JSON.stringify({
      format_version: '1.2',
      terraform_version: '1.9.8',
      resource_changes: [
        {
          address: 'aws_instance.ok',
          mode: 'managed',
          type: 'aws_instance',
          name: 'ok',
          change: { actions: ['update'], before: { secret: SECRET }, after: { secret: SECRET } },
        },
      ],
    }),
  );
  writeFileSync(
    join(dir, 'delete.json'),
    JSON.stringify({
      format_version: '1.2',
      terraform_version: '1.9.8',
      resource_changes: [
        {
          address: 'aws_instance.gone',
          mode: 'managed',
          type: 'aws_instance',
          name: 'gone',
          change: { actions: ['delete'], before: { secret: SECRET }, after: null },
        },
      ],
    }),
  );
  const digest = analyzePlan(buildDemoPlan()).plan.digest;
  writeFileSync(
    join(dir, 'waiver.json'),
    JSON.stringify({
      waivers: [
        {
          planDigest: digest,
          expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
          reason: 'maintenance window',
          approvedBy: 'oncall@example.com',
        },
      ],
    }),
  );
  writeFileSync(
    join(dir, 'wrong-waiver.json'),
    JSON.stringify({
      waivers: [{ planDigest: 'f'.repeat(64), expiresAt: new Date(Date.now() + 3_600_000).toISOString() }],
    }),
  );
});

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe('planbrake check CLI', () => {
  test('blocks the demo plan with exit code 2 and redacts values', async () => {
    const result = await run(['check', join(dir, 'demo.json')]);
    expect(result.code).toBe(2);
    expect(result.stdout).toContain('Gate: BLOCKED');
    expect(result.stdout).toContain('module.data.aws_db_instance.primary');
    expect(result.stdout).toContain('[replace_delete_before_create]');
    expect(result.stdout).toContain('order: delete-before-create');
    expect(result.stdout).not.toContain('DEMO_SECRET_SHOULD_NOT_LEAK');
    expect(result.stderr).toBe('');
  });

  test('passes a benign update with exit code 0', async () => {
    const result = await run(['check', join(dir, 'update.json')]);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain('Gate: PASS');
    expect(result.stdout).not.toContain(SECRET);
  });

  test('--fail-on overrides the policy threshold', async () => {
    const blocked = await run(['check', join(dir, 'delete.json')]);
    expect(blocked.code).toBe(2);
    expect(blocked.stdout).toContain('max-destroy-budget');
    const passed = await run(['check', join(dir, 'delete.json'), '--fail-on', 'critical']);
    expect(passed.code).toBe(0);
    expect(passed.stdout).toContain('Gate: PASS');
  });

  test('emits markdown, sarif, json, github and svg formats', async () => {
    const plan = join(dir, 'demo.json');
    const markdown = await run(['check', plan, '--format', 'markdown']);
    expect(markdown.code).toBe(2);
    expect(markdown.stdout).toContain('## PlanBrake Terraform Gate — BLOCKED');
    expect(markdown.stdout).toContain('delete-before-create');
    expect(markdown.stdout).not.toContain('DEMO_SECRET_SHOULD_NOT_LEAK');

    const sarif = await run(['check', plan, '--format', 'sarif']);
    expect(sarif.code).toBe(2);
    const sarifJson = JSON.parse(sarif.stdout);
    expect(sarifJson.version).toBe('2.1.0');
    expect(sarifJson.runs[0].tool.driver.name).toBe('PlanBrake');
    expect(sarifJson.runs[0].results.length).toBeGreaterThan(0);

    const json = await run(['check', plan, '--format', 'json']);
    expect(json.code).toBe(2);
    const analysis = JSON.parse(json.stdout);
    expect(analysis.product).toBe('planbrake');
    expect(analysis.gate).toMatchObject({ decision: 'blocked', blocked: true });
    expect(analysis.plan.digest).toMatch(/^[a-f0-9]{64}$/);

    const github = await run(['check', plan, '--format', 'github']);
    expect(github.code).toBe(2);
    expect(github.stdout).toContain('::error');
    expect(github.stdout).toContain('PlanBrake protected-resource (critical)');

    const svg = await run(['check', plan, '--format', 'svg']);
    expect(svg.code).toBe(2);
    expect(svg.stdout.trim().startsWith('<svg')).toBe(true);
    expect(svg.stdout).toContain('</svg>');
  });

  test('writes to -o output file and leaves stdout empty', async () => {
    const target = join(dir, 'report.md');
    const result = await run(['check', join(dir, 'demo.json'), '--format', 'markdown', '-o', target]);
    expect(result.code).toBe(2);
    expect(result.stdout).toBe('');
    const written = readFileSync(target, 'utf8');
    expect(written).toContain('## PlanBrake Terraform Gate — BLOCKED');
    expect(written).not.toContain('DEMO_SECRET_SHOULD_NOT_LEAK');
  });

  test('policy waivers override only the exact matching digest', async () => {
    const waived = await run(['check', join(dir, 'demo.json'), '--policy', join(dir, 'waiver.json')]);
    expect(waived.code).toBe(0);
    expect(waived.stdout).toContain('Gate: WAIVED');

    const json = await run([
      'check',
      join(dir, 'demo.json'),
      '--policy',
      join(dir, 'waiver.json'),
      '--format',
      'json',
    ]);
    expect(json.code).toBe(0);
    expect(JSON.parse(json.stdout).gate.decision).toBe('waived');

    const wrong = await run(['check', join(dir, 'demo.json'), '--policy', join(dir, 'wrong-waiver.json')]);
    expect(wrong.code).toBe(2);
    expect(wrong.stdout).toContain('Gate: BLOCKED');
  });

  test('reports usage, file and JSON errors with exit code 1 without leaking input', async () => {
    const invalidJson = join(dir, 'invalid.json');
    writeFileSync(invalidJson, `{"secret":"${SECRET}", not json`);
    const invalid = await run(['check', invalidJson]);
    expect(invalid.code).toBe(1);
    expect(invalid.stderr).toContain('Invalid plan JSON');
    expect(invalid.stdout).toBe('');
    expect(invalid.stderr).not.toContain(SECRET);

    const missing = await run(['check', join(dir, 'does-not-exist.json')]);
    expect(missing.code).toBe(1);
    expect(missing.stderr).toContain('Could not read plan file');

    const badFormat = await run(['check', join(dir, 'demo.json'), '--format', 'xml']);
    expect(badFormat.code).toBe(1);
    expect(badFormat.stderr).toContain('Invalid --format');

    const badFailOn = await run(['check', join(dir, 'demo.json'), '--fail-on', 'low']);
    expect(badFailOn.code).toBe(1);
    expect(badFailOn.stderr).toContain('Invalid --fail-on');

    const badPolicy = join(dir, 'bad-policy.json');
    writeFileSync(badPolicy, JSON.stringify({ failOn: 'nope' }));
    const policyResult = await run(['check', join(dir, 'demo.json'), '--policy', badPolicy]);
    expect(policyResult.code).toBe(1);
    expect(policyResult.stderr).toContain('failOn');

    const invalidPolicyJson = join(dir, 'invalid-policy.json');
    writeFileSync(invalidPolicyJson, '{ nope');
    const invalidPolicy = await run(['check', join(dir, 'demo.json'), '--policy', invalidPolicyJson]);
    expect(invalidPolicy.code).toBe(1);
    expect(invalidPolicy.stderr).toContain('Invalid policy JSON');

    const noArgs = await run([]);
    expect(noArgs.code).toBe(1);
    expect(noArgs.stderr).toContain('Usage');

    const tooMany = await run(['check', join(dir, 'demo.json'), 'extra.json']);
    expect(tooMany.code).toBe(1);
  });

  test('help and version exit 0', async () => {
    const help = await run(['--help']);
    expect(help.code).toBe(0);
    expect(help.stdout).toContain('planbrake check <plan.json>');
    expect(help.stdout).toContain('Exit codes');

    const version = await run(['--version']);
    expect(version.code).toBe(0);
    expect(version.stdout.trim()).toBe('planbrake 1.0.0');
  });
});
