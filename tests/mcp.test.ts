import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { buildDemoPlan, type Analysis } from '../src/engine/index';
import { handleMcpMessage } from '../src/mcp';

interface AnalyzeEnvelope {
  result: {
    content: { type: string; text: string }[];
    structuredContent: Analysis;
    isError?: boolean;
  };
}

function analyzeToolCall(message: Record<string, unknown>): AnalyzeEnvelope {
  const response = handleMcpMessage(message);
  if (!response) throw new Error('Expected MCP response');
  return response as unknown as AnalyzeEnvelope;
}

const cliPath = join(import.meta.dir, '..', 'src', 'cli.ts');
const SECRET = 'MCP_SECRET_NEVER_RETURN_ME';

async function runMcp(lines: string[]) {
  const input = `${lines.join('\n')}\n`;
  const proc = Bun.spawn(['bun', cliPath, 'mcp'], {
    stdin: new Blob([input]),
    stdout: 'pipe',
    stderr: 'pipe',
  });
  const [stdout, stderr, code] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]);
  const responses = stdout
    .split('\n')
    .filter((line) => line.trim())
    .map((line) => JSON.parse(line));
  return { responses, stdout, stderr, code };
}

const minimalPlan = {
  format_version: '1.2',
  terraform_version: '1.9.8',
  resource_changes: [
    {
      address: 'aws_db_instance.db',
      mode: 'managed',
      type: 'aws_db_instance',
      name: 'db',
      provider_name: 'registry.terraform.io/hashicorp/aws',
      change: {
        actions: ['delete', 'create'],
        before: { password: SECRET },
        after: { password: SECRET },
        after_sensitive: { password: true },
        replace_paths: [['identifier']],
      },
    },
  ],
};

describe('MCP stdio server', () => {
  test('speaks JSON-RPC 2.0 and exposes both tools', async () => {
    const lines = [
      JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'test', version: '1' } },
      }),
      JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
      JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
      JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'analyze_terraform_plan', arguments: { plan: JSON.stringify(minimalPlan), format: 'markdown' } },
      }),
      JSON.stringify({
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: { name: 'analyze_terraform_plan', arguments: { demo: true, format: 'json' } },
      }),
      JSON.stringify({
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: { name: 'explain_planbrake_policy', arguments: {} },
      }),
      JSON.stringify({ jsonrpc: '2.0', id: 6, method: 'ping' }),
      JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'does/not/exist' }),
      JSON.stringify({
        jsonrpc: '2.0',
        id: 8,
        method: 'tools/call',
        params: { name: 'analyze_terraform_plan', arguments: { plan: { nope: true } } },
      }),
      JSON.stringify({
        jsonrpc: '2.0',
        id: 9,
        method: 'tools/call',
        params: { name: 'unknown_tool', arguments: {} },
      }),
      '{not json',
    ];
    const { responses, stdout, stderr, code } = await runMcp(lines);
    expect(code).toBe(0);
    expect(stderr).toBe('');
    const byId = new Map(responses.filter((r) => r.id !== null).map((r) => [r.id, r]));
    expect(byId.size).toBe(9);

    expect(byId.get(1).result.protocolVersion).toBe('2025-03-26');
    expect(byId.get(1).result.serverInfo).toEqual({ name: 'planbrake', version: '1.0.0' });
    expect(byId.get(1).result.capabilities.tools).toBeDefined();

    const tools = byId.get(2).result.tools;
    expect(tools.map((t: { name: string }) => t.name)).toEqual([
      'analyze_terraform_plan',
      'explain_planbrake_policy',
    ]);
    expect(tools[0].inputSchema.properties.plan).toBeDefined();

    const analyzed = byId.get(3).result;
    expect(analyzed.isError).toBeFalsy();
    expect(analyzed.content[0].type).toBe('text');
    expect(analyzed.content[0].text).toContain('PlanBrake Terraform Gate — BLOCKED');
    expect(analyzed.structuredContent.gate.decision).toBe('blocked');
    expect(analyzed.structuredContent.plan.digest).toMatch(/^[a-f0-9]{64}$/);
    expect(analyzed.structuredContent.destructive[0].address).toBe('aws_db_instance.db');

    const demoResult = byId.get(4).result;
    expect(demoResult.structuredContent.summary.total).toBe(63);
    expect(demoResult.structuredContent.gate.decision).toBe('blocked');

    const explained = byId.get(5).result;
    expect(explained.content[0].text).toContain('protected');
    expect(explained.content[0].text).toContain('planDigest');
    expect(explained.structuredContent.rules).toContain('protected-resource');
    expect(explained.structuredContent.classifications).toContain('replace_delete_before_create');

    expect(byId.get(6).result).toEqual({});
    expect(byId.get(7).error.code).toBe(-32601);
    expect(byId.get(8).result.isError).toBe(true);
    expect(byId.get(8).result.content[0].text).toContain('Missing Terraform plan fields');
    expect(byId.get(9).error.code).toBe(-32602);

    const parseError = responses.find((r) => r.id === null);
    expect(parseError.error.code).toBe(-32700);
    expect(stdout).not.toContain(SECRET);
    expect(stdout).not.toContain('DEMO_SECRET_SHOULD_NOT_LEAK');
    expect(responses.filter((r) => r.id === 1).length).toBe(1);
    expect(responses.length).toBe(10);
  });

  test('analyzes plans with policy waivers and failOn override', async () => {
    const plan = buildDemoPlan();
    const baselineResponse = analyzeToolCall({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'analyze_terraform_plan', arguments: { plan, format: 'json' } },
    });
    const digest = baselineResponse.result.structuredContent.plan.digest;
    const waivedResponse = analyzeToolCall({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'analyze_terraform_plan',
        arguments: {
          plan,
          policy: {
            waivers: [
              {
                planDigest: digest,
                expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
                reason: 'approved change',
              },
            ],
          },
        },
      },
    });
    expect(waivedResponse.result.structuredContent.gate.decision).toBe('waived');
    expect(waivedResponse.result.structuredContent.waiver?.reason).toBe('approved change');

    const thresholdResponse = analyzeToolCall({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'analyze_terraform_plan',
        arguments: {
          plan: {
            format_version: '1.2',
            resource_changes: [
              {
                address: 'aws_instance.a',
                type: 'aws_instance',
                name: 'a',
                change: { actions: ['delete'] },
              },
            ],
          },
          policy: { protected: [], stateful: [] },
          failOn: 'critical',
        },
      },
    });
    expect(thresholdResponse.result.structuredContent.gate).toMatchObject({ decision: 'pass', failOn: 'critical' });
  });

  test('handles invalid JSON-RPC requests and batches', () => {
    expect(handleMcpMessage(null)).toMatchObject({ error: { code: -32600 } });
    expect(handleMcpMessage({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: null })).toMatchObject({
      error: { code: -32602 },
    });
    expect(handleMcpMessage({ jsonrpc: '2.0', method: 'notifications/initialized' })).toBeNull();
    expect(handleMcpMessage({ jsonrpc: '2.0', id: 1, method: 'tools/list' })).toMatchObject({
      jsonrpc: '2.0',
      id: 1,
    });
  });

  test('mcp.ts and engine sources use no Bun runtime APIs', () => {
    const engineDir = join(import.meta.dir, '..', 'src', 'engine');
    const files = [join(import.meta.dir, '..', 'src', 'mcp.ts')];
    for (const name of readdirSync(engineDir)) {
      if (name.endsWith('.ts')) files.push(join(engineDir, name));
    }
    for (const file of files) {
      const source = readFileSync(file, 'utf8');
      expect(source).not.toMatch(/\bBun\./);
      expect(source).not.toContain("from 'bun:");
      expect(source).not.toContain('from "bun:');
    }
  });
});
