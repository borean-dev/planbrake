import { replacementBadge } from './svg';
import type { Analysis, Finding, RuleId, Severity } from './types';

function escapeMarkdown(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\|/g, '\\|')
    .replace(/`/g, "'")
    .replace(/\r?\n/g, ' ');
}

function mdCode(text: string): string {
  return `\`${escapeMarkdown(text)}\``;
}

function tableCell(text: string): string {
  return escapeMarkdown(text);
}

function truncate(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

function gateLabel(decision: Analysis['gate']['decision']): string {
  return decision === 'blocked' ? 'BLOCKED' : decision === 'waived' ? 'WAIVED' : 'PASS';
}

export function formatText(analysis: Analysis): string {
  const { summary, plan, gate, policy, findings, destructive } = analysis;
  const lines: string[] = [];
  lines.push('PlanBrake — Terraform plan gate');
  lines.push(`Plan digest: ${plan.digest}`);
  lines.push(`Terraform: ${plan.terraformVersion || 'unknown'} (format ${plan.formatVersion || 'unknown'})`);
  lines.push(
    `Changes: ${summary.total} total — ${summary.update} update, ${summary.create} create, ${summary.delete} delete, ${summary.replace} replace (${summary.replaceDeleteBeforeCreate} delete-before-create, ${summary.replaceCreateBeforeDestroy} create-before-destroy), ${summary.noOp} no-op, ${summary.read} read; ${summary.drift} drift`,
  );
  lines.push(`Destructive: ${summary.destructive}`);
  lines.push(`Policy: ${policy.name} | fail-on: ${gate.failOn}`);
  lines.push(
    `Gate: ${gateLabel(gate.decision)} (${gate.counts.critical} critical, ${gate.counts.high} high, ${gate.counts.medium} medium, ${gate.counts.low} low)`,
  );
  if (analysis.waiver) {
    const parts = [`Waiver active until ${analysis.waiver.expiresAt}`];
    if (analysis.waiver.approvedBy) parts.push(`approved by ${analysis.waiver.approvedBy}`);
    if (analysis.waiver.reason) parts.push(`reason: ${analysis.waiver.reason}`);
    lines.push(parts.join(' | '));
  }
  if (destructive.length) {
    lines.push('');
    lines.push('Destructive / replacement changes:');
    for (const change of destructive) {
      const parts = [
        `- [${change.classification}] ${change.address} (${change.type})`,
        `order: ${replacementBadge(change.classification)}`,
      ];
      if (change.replacePaths.length)
        parts.push(`replace_paths: ${change.replacePaths.map((path) => path.join('.')).join(', ')}`);
      if (change.actionReason) parts.push(`reason: ${change.actionReason}`);
      lines.push(parts.join(' | '));
    }
  }
  if (findings.length) {
    lines.push('');
    lines.push('Findings:');
    for (const finding of findings) {
      lines.push(`- [${finding.severity.toUpperCase()}] ${finding.rule}: ${finding.message}`);
    }
  } else {
    lines.push('');
    lines.push('No findings.');
  }
  return `${lines.join('\n')}\n`;
}

export function formatMarkdown(analysis: Analysis): string {
  const { summary, plan, gate, policy, findings, destructive } = analysis;
  const out: string[] = [];
  out.push(`## PlanBrake Terraform Gate — ${gateLabel(gate.decision)}`);
  out.push('');
  out.push(
    `**Plan digest:** ${mdCode(plan.digest)} · **Terraform:** ${escapeMarkdown(plan.terraformVersion || 'unknown')} · **Policy:** ${escapeMarkdown(policy.name)} · **Fail on:** ${gate.failOn}`,
  );
  out.push('');
  out.push('| Metric | Count |');
  out.push('| --- | ---: |');
  const metrics: [string, number][] = [
    ['Total changes', summary.total],
    ['Destructive', summary.destructive],
    ['Delete', summary.delete],
    ['Replace', summary.replace],
    ['Replace — delete-before-create', summary.replaceDeleteBeforeCreate],
    ['Replace — create-before-destroy', summary.replaceCreateBeforeDestroy],
    ['Create', summary.create],
    ['Update', summary.update],
    ['No-op', summary.noOp],
    ['Read', summary.read],
    ['Drift', summary.drift],
  ];
  for (const [label, value] of metrics) out.push(`| ${label} | ${value} |`);
  out.push('');
  if (analysis.waiver) {
    out.push(
      `> Waiver active until ${escapeMarkdown(analysis.waiver.expiresAt)}${
        analysis.waiver.approvedBy ? ` (approved by ${escapeMarkdown(analysis.waiver.approvedBy)})` : ''
      }${analysis.waiver.reason ? ` — ${escapeMarkdown(analysis.waiver.reason)}` : ''}.`,
    );
    out.push('');
  }
  out.push('### Findings');
  out.push('');
  if (findings.length === 0) {
    out.push('No findings. The plan is within policy.');
  } else {
    out.push('| Severity | Rule | Resource | Message |');
    out.push('| --- | --- | --- | --- |');
    for (const finding of findings) {
      out.push(
        `| ${finding.severity.toUpperCase()} | ${tableCell(finding.rule)} | ${
          finding.address ? mdCode(finding.address) : '—'
        } | ${tableCell(finding.message)} |`,
      );
    }
  }
  out.push('');
  out.push('### Destructive & replacement changes');
  out.push('');
  if (destructive.length === 0) {
    out.push('None. No deletes or replacements were found in `resource_changes`.');
  } else {
    out.push('| Resource | Type | Replacement order | Replace paths | Reason |');
    out.push('| --- | --- | --- | --- | --- |');
    for (const change of destructive) {
      const paths = change.replacePaths.length
        ? mdCode(change.replacePaths.map((path) => path.join('.')).join(', '))
        : '—';
      const reason = change.actionReason ? mdCode(change.actionReason) : '—';
      out.push(
        `| ${mdCode(change.address)} | ${mdCode(change.type)} | **${escapedBadge(change.classification)}** | ${paths} | ${reason} |`,
      );
    }
  }
  out.push('');
  out.push('### Protected-resource summary');
  out.push('');
  out.push(`- Protected patterns: ${policy.protected.map(mdCode).join(', ') || 'none'}`);
  out.push(`- Stateful patterns: ${policy.stateful.map(mdCode).join(', ') || 'none'}`);
  out.push(
    `- Budgets: max-destroy ${policy.budgets.maxDestroy}, max-replace ${policy.budgets.maxReplace}${
      Object.keys(policy.budgets.modules).length
        ? `, module budgets: ${Object.entries(policy.budgets.modules)
            .map(([name, budget]) => `${mdCode(name)} (destroy ${budget.maxDestroy}, replace ${budget.maxReplace})`)
            .join(', ')}`
        : ''
    }`,
  );
  out.push('');
  out.push(
    `<sub>Generated by PlanBrake ${escapeMarkdown(analysis.version)}. All attribute values were redacted; only structural addresses, types, actions and replace_paths were analyzed.</sub>`,
  );
  return `${out.join('\n')}\n`;
}

function escapedBadge(classification: string): string {
  return escapeMarkdown(replacementBadge(classification as Analysis['changes'][number]['classification']));
}

const SARIF_RULES: { id: RuleId; name: string; level: 'error' | 'warning' | 'note'; short: string; full: string }[] = [
  {
    id: 'protected-resource',
    name: 'ProtectedResource',
    level: 'error',
    short: 'Protected resource changed destructively',
    full: 'A resource matching a protected address or type pattern is scheduled for deletion or replacement.',
  },
  {
    id: 'stateful-delete-before-create',
    name: 'StatefulDeleteBeforeCreate',
    level: 'error',
    short: 'Stateful resource uses delete-before-create replacement',
    full: 'A stateful resource type is scheduled for delete-before-create replacement, risking irreversible data loss.',
  },
  {
    id: 'stateful-delete',
    name: 'StatefulDelete',
    level: 'error',
    short: 'Stateful resource deleted',
    full: 'A stateful resource type is scheduled for deletion.',
  },
  {
    id: 'max-destroy-budget',
    name: 'MaxDestroyBudget',
    level: 'warning',
    short: 'Global destroy budget exceeded',
    full: 'The number of delete actions in the plan exceeds the configured global max-destroy budget.',
  },
  {
    id: 'max-replace-budget',
    name: 'MaxReplaceBudget',
    level: 'warning',
    short: 'Global replace budget exceeded',
    full: 'The number of replacement actions in the plan exceeds the configured global max-replace budget.',
  },
  {
    id: 'module-max-destroy-budget',
    name: 'ModuleMaxDestroyBudget',
    level: 'warning',
    short: 'Module destroy budget exceeded',
    full: 'The number of delete actions in a module exceeds that module budget.',
  },
  {
    id: 'module-max-replace-budget',
    name: 'ModuleMaxReplaceBudget',
    level: 'warning',
    short: 'Module replace budget exceeded',
    full: 'The number of replacement actions in a module exceeds that module budget.',
  },
  {
    id: 'unrecognized-action',
    name: 'UnrecognizedAction',
    level: 'warning',
    short: 'Unrecognized Terraform action sequence',
    full: 'A resource change uses an action sequence outside the standard Terraform plan classifications.',
  },
  {
    id: 'resource-drift',
    name: 'ResourceDrift',
    level: 'note',
    short: 'Resource drift detected',
    full: 'A resource_drift entry shows detected drift outside the planned changes.',
  },
];

function sarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

export function formatSarif(analysis: Analysis): string {
  const rules = SARIF_RULES.map((rule) => ({
    id: rule.id,
    name: rule.name,
    shortDescription: { text: rule.short },
    fullDescription: { text: rule.full },
    defaultConfiguration: { level: rule.level },
    properties: { category: 'terraform-plan' },
  }));
  const results = analysis.findings.map((finding: Finding) => ({
    ruleId: finding.rule,
    ruleIndex: SARIF_RULES.findIndex((rule) => rule.id === finding.rule),
    level: sarifLevel(finding.severity),
    message: { text: finding.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: 'terraform-plan.json' },
        },
      },
    ],
    partialFingerprints: { 'planbrakeFinding/v1': finding.id },
    properties: {
      severity: finding.severity,
      address: finding.address ?? null,
      type: finding.type ?? null,
      module: finding.module ?? null,
      classification: finding.classification ?? null,
    },
  }));
  const report = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'PlanBrake',
            version: analysis.version,
            semanticVersion: analysis.version,
            rules,
          },
        },
        results,
        properties: {
          planDigest: analysis.plan.digest,
          terraformVersion: analysis.plan.terraformVersion,
          gate: {
            decision: analysis.gate.decision,
            blocked: analysis.gate.blocked,
            failOn: analysis.gate.failOn,
            counts: analysis.gate.counts,
          },
          policy: { name: analysis.policy.name, failOn: analysis.policy.failOn },
          waiver: analysis.waiver,
          summary: analysis.summary,
        },
      },
    ],
  };
  return `${JSON.stringify(report, null, 2)}\n`;
}

function escapeGitHubData(text: string): string {
  return text.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

function escapeGitHubProperty(text: string): string {
  return escapeGitHubData(text).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

export function formatGithub(analysis: Analysis): string {
  const lines: string[] = [];
  const gateLevel = analysis.gate.decision === 'blocked' ? 'error' : 'notice';
  lines.push(
    `::${gateLevel} file=terraform-plan.json,title=${escapeGitHubProperty(
      `PlanBrake gate: ${gateLabel(analysis.gate.decision)}`,
    )}::${escapeGitHubData(
      `Plan digest ${analysis.plan.digest}; fail-on ${analysis.gate.failOn}; ${analysis.gate.counts.critical} critical, ${analysis.gate.counts.high} high, ${analysis.gate.counts.medium} medium, ${analysis.summary.destructive} destructive change(s).`,
    )}`,
  );
  for (const finding of analysis.findings) {
    const level = finding.severity === 'critical' || finding.severity === 'high' ? 'error' : finding.severity === 'medium' ? 'warning' : 'notice';
    const title = `PlanBrake ${finding.rule} (${finding.severity})${finding.address ? `: ${finding.address}` : ''}`;
    lines.push(
      `::${level} file=terraform-plan.json,title=${escapeGitHubProperty(
        truncate(title, 240),
      )}::${escapeGitHubData(finding.message)}`,
    );
  }
  return `${lines.join('\n')}\n`;
}

export function formatJson(analysis: Analysis): string {
  return `${JSON.stringify(analysis, null, 2)}\n`;
}

export function formatSvg(analysis: Analysis): string {
  return `${analysis.svg}\n`;
}

export type OutputFormat = 'text' | 'markdown' | 'json' | 'sarif' | 'github' | 'svg';

export const OUTPUT_FORMATS: OutputFormat[] = ['text', 'markdown', 'json', 'sarif', 'github', 'svg'];

export function formatReport(format: OutputFormat, analysis: Analysis): string {
  switch (format) {
    case 'text':
      return formatText(analysis);
    case 'markdown':
      return formatMarkdown(analysis);
    case 'json':
      return formatJson(analysis);
    case 'sarif':
      return formatSarif(analysis);
    case 'github':
      return formatGithub(analysis);
    case 'svg':
      return formatSvg(analysis);
    default:
      throw new Error(`Unsupported format: ${String(format)}`);
  }
}

