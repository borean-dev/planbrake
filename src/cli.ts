#!/usr/bin/env bun
import { readFile, writeFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import {
  analyzePlan,
  formatReport,
  InputError,
  OUTPUT_FORMATS,
  VERSION,
  type FailOn,
  type OutputFormat,
} from './engine/index';
import { startMcpStdio } from './mcp';

export const USAGE = `planbrake ${VERSION} — Terraform plan destructive-change gate

Usage:
  planbrake check <plan.json> [--policy policy.json]
      [--format text|markdown|json|sarif|github|svg]
      [--fail-on critical|high|medium] [-o report]
  planbrake mcp
  planbrake --version
  planbrake --help

Input is the JSON output of \`terraform show -json tfplan\`. Attribute values are
never read, printed or stored — only structural addresses, types, ordered
actions, replace_paths and redacted output action names.

Exit codes:
  0  gate passed or was waived
  2  gate blocked by policy
  1  usage, file or JSON/policy error`;

function isFailOn(value: string): value is FailOn {
  return value === 'critical' || value === 'high' || value === 'medium';
}

function isOutputFormat(value: string): value is OutputFormat {
  return (OUTPUT_FORMATS as string[]).includes(value);
}

async function readText(path: string, label: string): Promise<string> {
  try {
    return await readFile(path, 'utf8');
  } catch {
    throw new Error(`Could not read ${label}: ${path}`);
  }
}

function parseJson(text: string, label: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`Invalid ${label} JSON`);
  }
}

export async function runCli(argv: string[]): Promise<number> {
  const { positionals, values } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      policy: { type: 'string' },
      format: { type: 'string', default: 'text' },
      'fail-on': { type: 'string' },
      output: { type: 'string', short: 'o' },
      help: { type: 'boolean', short: 'h' },
      version: { type: 'boolean' },
    },
  });

  if (values.version) {
    process.stdout.write(`planbrake ${VERSION}\n`);
    return 0;
  }
  if (values.help) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }

  const [command, planPath] = positionals;
  if (command === 'mcp') {
    if (positionals.length !== 1) throw new Error(USAGE);
    startMcpStdio();
    return 0;
  }
  if (command !== 'check' || positionals.length !== 2 || !planPath) throw new Error(USAGE);

  const format = values.format ?? 'text';
  if (!isOutputFormat(format))
    throw new Error('Invalid --format. Use text, markdown, json, sarif, github or svg');
  let failOn: FailOn | undefined;
  if (values['fail-on'] !== undefined) {
    if (!isFailOn(values['fail-on']))
      throw new Error('Invalid --fail-on. Use critical, high or medium');
    failOn = values['fail-on'];
  }

  const planText = await readText(planPath, 'plan file');
  if (Buffer.byteLength(planText, 'utf8') > 64 * 1024 * 1024)
    throw new Error('Plan file exceeds the 64 MB limit');
  const plan = parseJson(planText, 'plan');
  let policy: unknown;
  if (values.policy !== undefined) {
    policy = parseJson(await readText(values.policy, 'policy file'), 'policy');
  }

  const analysis = analyzePlan(plan, policy, { failOn });
  const output = formatReport(format, analysis);
  if (values.output) await writeFile(values.output, output, 'utf8');
  else process.stdout.write(output);
  return analysis.gate.blocked ? 2 : 0;
}

export async function main(argv: string[] = process.argv.slice(2)): Promise<number> {
  try {
    return await runCli(argv);
  } catch (error) {
    if (error instanceof InputError) {
      process.stderr.write(`planbrake: ${error.message}\n`);
      return 1;
    }
    const message = error instanceof Error ? error.message : 'Unexpected error';
    process.stderr.write(`planbrake: ${message}\n`);
    return 1;
  }
}

if (import.meta.main) {
  process.exitCode = await main();
}
