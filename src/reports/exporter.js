/**
 * Export scan results and remediation history into Markdown, JSON, or HTML reports.
 */

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function exportAsJson(scanResult, snapshots = []) {
  return JSON.stringify(
    {
      generatedAt: new Date().toISOString(),
      tool: 'PermGuard v1.0.0',
      ...scanResult,
      remediationHistory: snapshots
    },
    null,
    2
  );
}

export function exportAsMarkdown(scanResult, snapshots = []) {
  const { targetDir, scannedAt, durationMs, filesScanned, summary, findings } = scanResult;
  const lines = [
    '# PermGuard — Permission Misconfiguration Audit & Correction Report',
    '',
    `- **Target Workspace:** \`${targetDir}\``,
    `- **Scanned At:** ${scannedAt}`,
    `- **Files Scanned:** ${filesScanned} (${durationMs} ms)`,
    `- **Security Posture Score:** **${summary.score}/100** (${summary.posture})`,
    `- **Findings:** ${summary.open} open (${summary.bySeverity.critical} Critical, ${summary.bySeverity.high} High, ${summary.bySeverity.medium} Medium, ${summary.bySeverity.low} Low) | ${summary.fixed} fixed | ${summary.ignored} ignored`,
    '',
    '## Findings Summary',
    '',
    '| ID | Severity | Domain | File | Current State | Recommendation | Status |',
    '|---|---|---|---|---|---|---|'
  ];

  for (const f of findings) {
    lines.push(
      `| \`${f.ruleId}\` | **${f.severity.toUpperCase()}** | ${f.domainLabel} | \`${f.relativePath}:${f.line}\` | ${String(f.currentState).replace(/\|/g, '\\|')} | ${String(f.recommendation).replace(/\|/g, '\\|')} | ${f.status} |`
    );
  }

  if (snapshots.length > 0) {
    lines.push('', '## Remediation & Change Documentation', '');
    for (const snap of snapshots) {
      lines.push(
        `### Snapshot \`${snap.snapshotId}\``,
        `- **Applied At:** ${snap.createdAt}`,
        `- **Status:** ${snap.rolledBackAt ? `Rolled back at ${snap.rolledBackAt}` : 'Active'}`,
        ''
      );
      for (const r of snap.results || []) {
        lines.push(`- \`${r.ruleId}\` (${r.relativePath}): **${r.status}** — ${r.summary}`);
      }
      lines.push('');
    }
  }

  return lines.join('\n');
}

export function exportAsHtml(scanResult, snapshots = []) {
  const { targetDir, scannedAt, filesScanned, summary, findings } = scanResult;
  const rows = findings
    .map(
      (f) => `<tr>
        <td><code>${escapeHtml(f.ruleId)}</code></td>
        <td><span class="sev sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</span></td>
        <td>${escapeHtml(f.domainLabel)}</td>
        <td><code>${escapeHtml(f.relativePath)}:${f.line}</code></td>
        <td>${escapeHtml(f.title)}</td>
        <td><code>${escapeHtml(f.currentState)}</code></td>
        <td>${escapeHtml(f.status)}</td>
      </tr>`
    )
    .join('\n');

  const historyHtml = snapshots
    .map(
      (s) => `<div class="snap">
        <strong>${escapeHtml(s.snapshotId)}</strong> — ${escapeHtml(s.createdAt)} (${s.rolledBackAt ? 'Rolled Back' : 'Applied'})
        <ul>${(s.results || []).map((r) => `<li><code>${escapeHtml(r.ruleId)}</code> ${escapeHtml(r.relativePath)}: ${escapeHtml(r.summary)}</li>`).join('')}</ul>
      </div>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>PermGuard Security Audit Report</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 32px; }
  .wrap { max-width: 1180px; margin: 0 auto; }
  h1 { color: #38bdf8; margin-bottom: 6px; }
  .meta { color: #94a3b8; font-size: 14px; margin-bottom: 24px; }
  .cards { display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin-bottom: 24px; }
  .card { background: #1e293b; padding: 16px; border-radius: 10px; border: 1px solid #334155; }
  .card .num { font-size: 28px; font-weight: 700; }
  table { width: 100%; border-collapse: collapse; background: #0f172a; border-radius: 10px; overflow: hidden; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #1e293b; font-size: 13px; }
  th { background: #1e293b; color: #cbd5e1; }
  .sev { padding: 2px 8px; border-radius: 999px; font-weight: 700; font-size: 11px; }
  .sev-critical { background: #7f1d1d; color: #fecaca; }
  .sev-high { background: #7c2d12; color: #fed7aa; }
  .sev-medium { background: #78350f; color: #fde68a; }
  .sev-low { background: #1e3a8a; color: #bfdbfe; }
  .snap { background: #1e293b; padding: 12px 16px; border-radius: 8px; margin-top: 12px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>PermGuard — Permission Audit &amp; Remediation Report</h1>
  <div class="meta">Target: <code>${escapeHtml(targetDir)}</code> | Scanned: ${escapeHtml(scannedAt)} | Files: ${filesScanned}</div>
  <div class="cards">
    <div class="card"><div>Posture Score</div><div class="num">${summary.score}/100</div></div>
    <div class="card"><div>Critical</div><div class="num">${summary.bySeverity.critical}</div></div>
    <div class="card"><div>High</div><div class="num">${summary.bySeverity.high}</div></div>
    <div class="card"><div>Medium</div><div class="num">${summary.bySeverity.medium}</div></div>
    <div class="card"><div>Fixed</div><div class="num">${summary.fixed}</div></div>
  </div>
  <table>
    <thead><tr><th>Rule</th><th>Severity</th><th>Domain</th><th>Location</th><th>Issue</th><th>Current State</th><th>Status</th></tr></thead>
    <tbody>${rows}</tbody>
  </table>
  ${snapshots.length ? `<h2>Applied Changes &amp; Snapshots</h2>${historyHtml}` : ''}
</div>
</body>
</html>`;
}
