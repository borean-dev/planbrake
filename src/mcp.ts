// MCP stdio server for PlanBrake — JSON-RPC 2.0, newline-delimited.
// Pure Node/Bun compatible: no Bun runtime APIs and no web-framework imports.
import {
  analyzePlan,
  buildDemoPlan,
  formatMarkdown,
  formatText,
  InputError,
  VERSION,
} from './engine/index';
import { isRecord } from './engine/guards';
import type { Analysis, FailOn } from './engine/types';

export const MCP_PROTOCOL_VERSION = '2024-11-05';

export interface McpInput {
  setEncoding?(encoding: string): unknown;
  on(event: 'data', listener: (chunk: string | Uint8Array) => void): unknown;
  on(event: 'end', listener: () => void): unknown;
}

export interface McpOutput {
  write(chunk: string): unknown;
}

export class RpcError extends Error {
  constructor(
    public code: number,
    message: string,
  ) {
    super(message);
  }
}

function rpcResult(id: unknown, result: unknown) {
  return { jsonrpc: '2.0', id, result };
}

function rpcError(id: unknown, code: number, message: string) {
  return { jsonrpc: '2.0', id, error: { code, message } };
}

const TOOLS = [
  {
    name: 'analyze_terraform_plan',
    description:
      'Analyze a Terraform JSON plan from `terraform show -json tfplan`. Redacts every attribute value and returns the deterministic plan digest, structural change classification, protected-resource and blast-radius findings, gate decision, and optional Markdown/JSON/SARIF-ready data.',
    inputSchema: {
      type: 'object',
      properties: {
        plan: {
          description:
            'The Terraform plan JSON object, or a JSON string of it. Attribute values (before/after) are ignored and never returned.',
          oneOf: [{ type: 'object' }, { type: 'string' }],
        },
        policy: {
          type: 'object',
          description:
            'Optional PlanBrake policy. Keys: protected (glob array), stateful (glob array), budgets {maxDestroy, maxReplace, modules}, failOn (critical|high|medium), waivers [{planDigest, expiresAt, reason, approvedBy}].',
        },
        failOn: {
          type: 'string',
          enum: ['critical', 'high', 'medium'],
          description: 'Override the policy failOn threshold.',
        },
        format: {
          type: 'string',
          enum: ['json', 'markdown', 'text'],
          description: 'Text report format for the content block. structuredContent always carries the full analysis.',
          default: 'json',
        },
        now: {
          type: 'number',
          description: 'Optional epoch milliseconds for deterministic waiver-expiry evaluation.',
        },
        demo: {
          type: 'boolean',
          description: 'Set true to analyze the built-in 63-change production demo plan instead of supplying plan.',
        },
      },
    },
  },
  {
    name: 'explain_planbrake_policy',
    description:
      'Explain the PlanBrake policy schema, default protected and stateful resource patterns, budget semantics, finding rules, fail-on thresholds, plan-digest waivers and CLI exit codes.',
    inputSchema: {
      type: 'object',
      properties: {},
    },
  },
];

const POLICY_EXPLANATION = `PlanBrake policy reference (v${VERSION})

A policy is a JSON object. Every key is optional.

{
  "name": "production",
  "protected": ["*.aws_db_instance.*", "*.aws_rds_cluster.*", "*.google_sql_database_instance.*", "*.aws_s3_bucket.*", "*.azurerm_postgresql_*"],
  "stateful": ["aws_db_instance", "aws_rds_cluster", "aws_dynamodb_table", "azurerm_postgresql_*"],
  "budgets": {
    "maxDestroy": 0,
    "maxReplace": 0,
    "modules": { "module.data": { "maxDestroy": 0, "maxReplace": 0 } }
  },
  "failOn": "high",
  "waivers": [
    {
      "planDigest": "<exact 64-character SHA-256 plan digest>",
      "expiresAt": "2026-12-31T00:00:00Z",
      "reason": "approved database maintenance window",
      "approvedBy": "oncall@example.com"
    }
  ]
}

Rules
- protected: glob patterns matched against the resource address (leading "*." also matches root-level addresses), address with a leading dot, and the resource type. Destructive changes (delete, replace delete-before-create, replace create-before-destroy) on a protected resource produce a CRITICAL "protected-resource" finding.
- stateful: type glob patterns. A delete-before-create replacement on a stateful type produces a CRITICAL "stateful-delete-before-create" finding; a plain delete produces a CRITICAL "stateful-delete" finding.
- budgets.maxDestroy / budgets.maxReplace: global caps. Delete actions count toward maxDestroy. Both replacement orders (delete-before-create and create-before-destroy) count toward maxReplace. Exceeding a budget produces a HIGH finding.
- budgets.modules: per-module caps keyed by module address (for example "module.data" or "module.prod.*"; use "root" for root-module resources). Omitted module caps inherit the global budget.
- failOn: critical | high | medium. Severity ranks are critical > high > medium > low > info. The gate blocks when any finding is at or above failOn.
- waivers: exact plan-digest overrides. A waiver applies only when its planDigest exactly equals the plan's SHA-256 digest and expiresAt is in the future (ISO-8601 string or epoch time). A valid waiver marks the gate WAIVED and does not block. Changing any structural change or replace_path changes the digest; changing only attribute values does not.

Action classification
["create"] -> create
["update"] -> update
["delete"] -> delete
["delete","create"] -> replace_delete_before_create (downgraded as delete-before-create; causes downtime and can lose data)
["create","delete"] -> replace_create_before_destroy (create-before-destroy)
["no-op"] -> no-op
["read"] -> read
anything else -> unknown (MEDIUM finding)

Plan digest
Deterministic SHA-256 over sorted redacted structural changes: address, type, name, provider, module, mode, ordered actions, action reason, replace_paths, index, output actions, plus format version. Attribute values (before/after/sensitive values) are never read, printed or stored.

CLI
planbrake check <plan.json> [--policy policy.json] [--format text|markdown|json|sarif|github|svg] [--fail-on critical|high|medium] [-o report]
Exit codes: 0 = pass or waived; 2 = blocked by policy; 1 = usage, file or JSON/policy error.
planbrake mcp starts this JSON-RPC 2.0 stdio server.

Pricing
Free: browser visualizer, local CLI and MCP server.
Starter $29/mo: 5 workspaces, saved policies and shared blast-radius budgets.
Pro $79/mo: 25 workspaces, plan-digest approvals with expiry and workspace API.
Team $149/mo: unlimited workspaces and multi-org decision audit exports.`;

function runAnalyzeTool(args: Record<string, unknown>): { content: { type: 'text'; text: string }[]; structuredContent: Analysis } {
  let plan: unknown;
  if (args.demo === true && args.plan === undefined) plan = buildDemoPlan();
  else if (typeof args.plan === 'string') {
    try {
      plan = JSON.parse(args.plan);
    } catch {
      throw new InputError('plan string is not valid JSON');
    }
  } else plan = args.plan;
  if (plan === undefined) throw new InputError('Missing required argument: plan');
  if (args.policy !== undefined && !isRecord(args.policy))
    throw new InputError('policy must be a JSON object');
  let failOn: FailOn | undefined;
  if (args.failOn !== undefined) {
    if (args.failOn !== 'critical' && args.failOn !== 'high' && args.failOn !== 'medium')
      throw new InputError('failOn must be critical, high or medium');
    failOn = args.failOn;
  }
  let now: number | undefined;
  if (args.now !== undefined) {
    if (typeof args.now !== 'number' || !Number.isFinite(args.now))
      throw new InputError('now must be epoch milliseconds');
    now = args.now;
  }
  const format = args.format ?? 'json';
  if (format !== 'json' && format !== 'markdown' && format !== 'text')
    throw new InputError('format must be json, markdown or text');
  const analysis = analyzePlan(plan, args.policy, { failOn, now });
  const text =
    format === 'markdown'
      ? formatMarkdown(analysis)
      : format === 'text'
        ? formatText(analysis)
        : JSON.stringify(analysis, null, 2);
  return { content: [{ type: 'text', text }], structuredContent: analysis };
}

export function handleMcpMessage(message: unknown): Record<string, unknown> | null {
  if (!isRecord(message)) {
    return rpcError(null, -32600, 'Invalid Request');
  }
  const hasId = Object.prototype.hasOwnProperty.call(message, 'id');
  const id = message.id ?? null;
  const method = message.method;
  if (typeof method !== 'string') {
    return hasId || message.jsonrpc === '2.0' ? rpcError(id, -32600, 'Invalid Request') : null;
  }
  if (method.startsWith('notifications/')) return null;
  try {
    if (method === 'initialize') {
      const params = isRecord(message.params) ? message.params : {};
      return hasId
        ? rpcResult(id, {
            protocolVersion:
              typeof params.protocolVersion === 'string' ? params.protocolVersion : MCP_PROTOCOL_VERSION,
            capabilities: { tools: { listChanged: false } },
            serverInfo: { name: 'planbrake', version: VERSION },
            instructions:
              'Use analyze_terraform_plan with `terraform show -json tfplan` output to check destructive Terraform changes without exposing attribute values. Use explain_planbrake_policy to learn the policy schema.',
          })
        : null;
    }
    if (method === 'ping') return hasId ? rpcResult(id, {}) : null;
    if (method === 'tools/list') {
      return hasId ? rpcResult(id, { tools: TOOLS }) : null;
    }
    if (method === 'tools/call') {
      if (!hasId) return null;
      const params = message.params;
      if (!isRecord(params)) throw new RpcError(-32602, 'Invalid params: expected {name, arguments}');
      if (typeof params.name !== 'string') throw new RpcError(-32602, 'Invalid params: missing tool name');
      const args = params.arguments === undefined ? {} : params.arguments;
      if (!isRecord(args)) throw new RpcError(-32602, 'Invalid params: arguments must be an object');
      if (params.name === 'analyze_terraform_plan') {
        try {
          return rpcResult(id, runAnalyzeTool(args));
        } catch (error) {
          if (error instanceof InputError) {
            return rpcResult(id, {
              content: [{ type: 'text', text: `Plan analysis failed: ${error.message}` }],
              isError: true,
            });
          }
          throw error;
        }
      }
      if (params.name === 'explain_planbrake_policy') {
        return rpcResult(id, {
          content: [{ type: 'text', text: POLICY_EXPLANATION }],
          structuredContent: {
            version: VERSION,
            rules: [
              'protected-resource',
              'stateful-delete-before-create',
              'stateful-delete',
              'max-destroy-budget',
              'max-replace-budget',
              'module-max-destroy-budget',
              'module-max-replace-budget',
              'unrecognized-action',
              'resource-drift',
            ],
            classifications: [
              'create',
              'update',
              'delete',
              'replace_delete_before_create',
              'replace_create_before_destroy',
              'no-op',
              'read',
              'unknown',
            ],
            exitCodes: { passOrWaived: 0, error: 1, blocked: 2 },
          },
        });
      }
      throw new RpcError(-32602, `Unknown tool: ${params.name}`);
    }
    return hasId ? rpcError(id, -32601, 'Method not found') : null;
  } catch (error) {
    if (error instanceof RpcError) return hasId ? rpcError(id, error.code, error.message) : null;
    if (error instanceof InputError) return hasId ? rpcError(id, -32602, error.message) : null;
    return hasId ? rpcError(id, -32603, 'Internal error') : null;
  }
}

export function startMcpStdio(
  input: McpInput = process.stdin as unknown as McpInput,
  output: McpOutput = process.stdout as unknown as McpOutput,
): void {
  const decoder = new TextDecoder();
  let buffer = '';
  const processLine = (line: string) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      output.write(`${JSON.stringify(rpcError(null, -32700, 'Parse error'))}\n`);
      return;
    }
    const responses: unknown[] = [];
    if (Array.isArray(parsed)) {
      if (parsed.length === 0) responses.push(rpcError(null, -32600, 'Invalid Request'));
      else for (const item of parsed) {
        const response = handleMcpMessage(item);
        if (response) responses.push(response);
      }
    } else {
      const response = handleMcpMessage(parsed);
      if (response) responses.push(response);
    }
    if (responses.length === 1) output.write(`${JSON.stringify(responses[0])}\n`);
    else if (responses.length > 1) output.write(`${JSON.stringify(responses)}\n`);
  };
  const handleChunk = (chunk: string | Uint8Array) => {
    if (typeof chunk === 'string') buffer += chunk;
    else buffer += decoder.decode(chunk, { stream: true });
    let newline = buffer.indexOf('\n');
    while (newline >= 0) {
      const line = buffer.slice(0, newline);
      buffer = buffer.slice(newline + 1);
      processLine(line);
      newline = buffer.indexOf('\n');
    }
    if (buffer.length > 32 * 1024 * 1024) {
      buffer = '';
      output.write(`${JSON.stringify(rpcError(null, -32700, 'Message too large'))}\n`);
    }
  };
  input.on('data', handleChunk);
  input.on('end', () => {
    if (buffer.trim()) processLine(buffer);
    buffer = '';
  });
  if (typeof input.setEncoding === 'function') input.setEncoding('utf8');
}
