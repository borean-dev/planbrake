import type { AnalysisBase, ChangeClassification } from './types';

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function clip(value: string, max: number): string {
  return value.length > max ? `${value.slice(0, max - 1)}…` : value;
}

const BADGE_LABELS: Record<string, string> = {
  replace_delete_before_create: 'delete-before-create',
  replace_create_before_destroy: 'create-before-destroy',
  delete: 'delete',
  create: 'create',
  update: 'update',
  read: 'read',
  'no-op': 'no-op',
  unknown: 'unknown',
};

const BADGE_COLORS: Record<string, string> = {
  replace_delete_before_create: '#dc2626',
  replace_create_before_destroy: '#d97706',
  delete: '#b91c1c',
  create: '#16a34a',
  update: '#2563eb',
  read: '#64748b',
  'no-op': '#475569',
  unknown: '#7c3aed',
};

export function replacementBadge(classification: ChangeClassification): string {
  return BADGE_LABELS[classification] ?? classification;
}

/** Deterministic standalone SVG summary of a plan's blast radius (all dynamic text XML-escaped). */
export function renderBlastRadiusSvg(analysis: AnalysisBase): string {
  const { summary, gate, plan, policy, destructive } = analysis;
  const gateColor =
    gate.decision === 'blocked' ? '#dc2626' : gate.decision === 'waived' ? '#d97706' : '#16a34a';
  const gateLabel = gate.decision.toUpperCase();

  const moduleCounts = new Map<string, { total: number; destructive: number }>();
  for (const change of analysis.changes) {
    const key = change.module ?? 'root';
    const entry = moduleCounts.get(key) ?? { total: 0, destructive: 0 };
    entry.total++;
    if (
      change.classification === 'delete' ||
      change.classification === 'replace_delete_before_create' ||
      change.classification === 'replace_create_before_destroy'
    )
      entry.destructive++;
    moduleCounts.set(key, entry);
  }
  const modules = [...moduleCounts.entries()]
    .sort((a, b) => b[1].destructive - a[1].destructive || b[1].total - a[1].total || a[0].localeCompare(b[0]))
    .slice(0, 6);
  const maxDestructive = Math.max(1, ...modules.map(([, counts]) => counts.destructive));

  const stats: [string, string, string][] = [
    ['Changes', String(summary.total), '#e2e8f0'],
    ['Destructive', String(summary.destructive), summary.destructive ? '#fca5a5' : '#86efac'],
    ['Replace', String(summary.replace), summary.replace ? '#fdba74' : '#86efac'],
    ['Delete', String(summary.delete), summary.delete ? '#fca5a5' : '#86efac'],
    ['Create', String(summary.create), '#93c5fd'],
    ['Drift', String(summary.drift), '#c4b5fd'],
  ];

  const statCards = stats
    .map(([label, value, color], index) => {
      const x = 32 + index * 150;
      return `<g transform="translate(${x},96)"><rect width="138" height="70" rx="10" fill="#111c2e" stroke="#1e2f47"/>
<text x="14" y="24" fill="#94a3b8" font-size="11" font-family="system-ui, sans-serif">${escapeXml(label)}</text>
<text x="14" y="54" fill="${color}" font-size="26" font-weight="700" font-family="system-ui, sans-serif">${escapeXml(value)}</text></g>`;
    })
    .join('\n');

  const moduleRows = modules
    .map(([name, counts], index) => {
      const y = 232 + index * 38;
      const width = Math.round((counts.destructive / maxDestructive) * 180);
      return `<g transform="translate(32,${y})">
<text x="0" y="12" fill="#e2e8f0" font-size="12" font-family="ui-monospace, Menlo, monospace">${escapeXml(clip(name, 30))}</text>
<rect x="0" y="18" width="180" height="8" rx="4" fill="#1e2f47"/>
<rect x="0" y="18" width="${Math.max(width, counts.destructive ? 6 : 0)}" height="8" rx="4" fill="#f97316"/>
<text x="300" y="26" fill="#94a3b8" font-size="11" font-family="system-ui, sans-serif" text-anchor="end">${counts.destructive} destructive / ${counts.total}</text></g>`;
    })
    .join('\n');

  const renderedDestructive = destructive.slice(0, 6);
  const destructiveRows = renderedDestructive
    .map((change, index) => {
      const y = 232 + index * 44;
      const badge = BADGE_LABELS[change.classification] ?? change.classification;
      const badgeColor = BADGE_COLORS[change.classification] ?? '#64748b';
      const paths = change.replacePaths.length
        ? ` · replace: ${change.replacePaths.map((path) => path.join('.')).join(', ')}`
        : '';
      return `<g transform="translate(492,${y})">
<text x="0" y="13" fill="#f8fafc" font-size="12" font-weight="600" font-family="ui-monospace, Menlo, monospace">${escapeXml(clip(change.address, 44))}</text>
<rect x="0" y="20" width="${Math.min(160, 8 + badge.length * 6.5)}" height="18" rx="9" fill="${badgeColor}"/>
<text x="8" y="33" fill="#ffffff" font-size="10" font-family="system-ui, sans-serif">${escapeXml(badge)}</text>
<text x="0" y="52" fill="#94a3b8" font-size="10" font-family="ui-monospace, Menlo, monospace">${escapeXml(clip(change.type + paths, 62))}</text></g>`;
    })
    .join('\n');

  const noneDestructive =
    destructive.length === 0
      ? `<text x="492" y="252" fill="#86efac" font-size="13" font-family="system-ui, sans-serif">No destructive or replacement changes.</text>`
      : '';
  const overflow =
    destructive.length > 6
      ? `<text x="492" y="${232 + 6 * 44 + 14}" fill="#fdba74" font-size="11" font-family="system-ui, sans-serif">+${destructive.length - 6} more in the report</text>`
      : '';

  const policyLine = `Policy: ${policy.name} · fail-on ${policy.failOn} · findings: ${gate.counts.critical} critical, ${gate.counts.high} high, ${gate.counts.medium} medium, ${gate.counts.low} low`;

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 560" width="960" height="560" role="img" aria-label="${escapeXml(`PlanBrake blast radius: ${summary.destructive} destructive changes, gate ${gate.decision}`)}">
<rect width="960" height="560" rx="14" fill="#0b1220"/>
<rect x="0" y="0" width="960" height="6" rx="3" fill="#f97316"/>
<text x="32" y="48" fill="#f8fafc" font-size="26" font-weight="700" font-family="system-ui, sans-serif">PlanBrake Blast Radius</text>
<text x="32" y="72" fill="#94a3b8" font-size="12" font-family="ui-monospace, Menlo, monospace">${escapeXml(`Terraform ${plan.terraformVersion || 'unknown'} · plan ${plan.digest.slice(0, 16)}`)}</text>
<rect x="760" y="26" width="168" height="34" rx="17" fill="${gateColor}"/>
<text x="844" y="48" fill="#ffffff" font-size="13" font-weight="700" text-anchor="middle" font-family="system-ui, sans-serif">${escapeXml(gateLabel)}</text>
${statCards}
<text x="32" y="208" fill="#f8fafc" font-size="13" font-weight="700" font-family="system-ui, sans-serif">Blast radius by module</text>
${moduleRows || `<text x="32" y="232" fill="#94a3b8" font-size="12" font-family="system-ui, sans-serif">No modules</text>`}
<text x="492" y="208" fill="#f8fafc" font-size="13" font-weight="700" font-family="system-ui, sans-serif">Destructive / replacement changes</text>
${destructiveRows}${noneDestructive}${overflow}
<rect x="32" y="512" width="896" height="1" fill="#1e2f47"/>
<text x="32" y="536" fill="#94a3b8" font-size="11" font-family="system-ui, sans-serif">${escapeXml(clip(policyLine, 120))}</text>
<text x="928" y="536" fill="#64748b" font-size="10" text-anchor="end" font-family="ui-monospace, Menlo, monospace">planbrake ${escapeXml(analysis.version)} · values redacted</text>
</svg>`;
}
