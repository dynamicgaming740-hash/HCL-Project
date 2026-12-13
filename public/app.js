const state = {
  targetDir: '',
  defaultTarget: '',
  projectRoot: '',
  scan: null,
  rules: [],
  selectedIds: new Set(),
  activeFinding: null
};

const SAMPLE_SNIPPETS = {
  iam_json: JSON.stringify(
    {
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'OverbroadAdmin',
          Effect: 'Allow',
          Action: '*',
          Resource: '*'
        },
        {
          Sid: 'PublicS3',
          Effect: 'Allow',
          Principal: '*',
          Action: 's3:GetObject',
          Resource: 'arn:aws:s3:::private-reports/*'
        }
      ]
    },
    null,
    2
  ),
  terraform: `resource "aws_s3_bucket_acl" "logs" {
  bucket = "prod-audit-logs"
  acl    = "public-read-write"
}

resource "aws_security_group_rule" "rdp" {
  type        = "ingress"
  from_port   = 3389
  to_port     = 3389
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}`,
  kubernetes: `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: super-reader
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: web
          image: nginx:latest
          securityContext:
            privileged: true
            runAsUser: 0`,
  dockerfile: `FROM node:20-alpine
WORKDIR /app
COPY . .
ENV API_SECRET_KEY=hardcoded_demo_key_123
USER root
CMD ["node", "index.js"]`,
  docker_compose: `services:
  api:
    image: my-api:latest
    privileged: true
    network_mode: host
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock`,
  npmrc: `registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=npm_plaintext_secret_12345`
};

const $ = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function toast(msg, kind = 'info') {
  const el = document.createElement('div');
  el.className = `toast toast-${kind}`;
  el.textContent = msg;
  $('toastContainer').appendChild(el);
  setTimeout(() => el.remove(), 3600);
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json' },
    ...opts
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function switchTab(tabName) {
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === tabName);
  });
  document.querySelectorAll('.tab-panel').forEach((panel) => {
    panel.classList.toggle('active', panel.id === `tab-${tabName}`);
  });
}

function renderScoreGauge(score, posture) {
  const circumference = 263.89;
  const offset = circumference - (score / 100) * circumference;
  const ring = $('scoreRingFg');
  ring.style.strokeDashoffset = String(offset);
  ring.style.stroke =
    score >= 85 ? '#10b981' : score >= 65 ? '#eab308' : score >= 40 ? '#f97316' : '#f43f5e';
  $('scoreValue').textContent = String(score);
  $('postureLabel').textContent = posture;
}

function renderDomainStrip(summary) {
  const domains = [
    { key: 'filesystem', label: 'Filesystem & OS' },
    { key: 'cloud_iam', label: 'Cloud IAM & IaC' },
    { key: 'kubernetes', label: 'Kubernetes RBAC' },
    { key: 'container_git', label: 'Git & Containers' }
  ];
  const currentFilter = $('domainFilter').value;
  $('domainStrip').innerHTML = domains
    .map((d) => {
      const count = summary.byDomain[d.key] || 0;
      const active = currentFilter === d.key ? 'active' : '';
      return `<div class="domain-chip ${active}" data-domain="${d.key}">
        <span>${escapeHtml(d.label)}</span>
        <strong>${count}</strong>
      </div>`;
    })
    .join('');

  $('domainStrip').querySelectorAll('.domain-chip').forEach((chip) => {
    chip.addEventListener('click', () => {
      const key = chip.dataset.domain;
      $('domainFilter').value = $('domainFilter').value === key ? 'all' : key;
      renderFindingsTable();
      renderDomainStrip(state.scan.summary);
    });
  });
}

function getFilteredFindings() {
  if (!state.scan) return [];
  const q = $('searchInput').value.trim().toLowerCase();
  const domain = $('domainFilter').value;
  const severity = $('severityFilter').value;
  const status = $('statusFilter').value;

  return state.scan.findings.filter((f) => {
    if (domain !== 'all' && f.domain !== domain) return false;
    if (severity !== 'all' && f.severity !== severity) return false;
    if (status !== 'all' && f.status !== status) return false;
    if (q) {
      const hay = `${f.ruleId} ${f.title} ${f.relativePath} ${f.description} ${f.currentState}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

function updateSelectionControls() {
  const count = state.selectedIds.size;
  $('selectedCount').textContent = `${count} selected`;
  $('fixSelectedBtn').disabled = count === 0;
  const visible = getFilteredFindings();
  $('selectAllCheckbox').checked = visible.length > 0 && visible.every((f) => state.selectedIds.has(f.id));
}

function renderFindingsTable() {
  const filtered = getFilteredFindings();
  const tbody = $('findingsBody');

  if (filtered.length === 0) {
    tbody.innerHTML =
      '<tr><td colspan="7" class="empty-cell">No findings match the active filters.</td></tr>';
    updateSelectionControls();
    return;
  }

  tbody.innerHTML = filtered
    .map((f) => {
      const checked = state.selectedIds.has(f.id) ? 'checked' : '';
      const actionLabel =
        f.status === 'ignored'
          ? '<span class="mono-code">Ignored</span>'
          : f.autoFixable
            ? `<button class="btn btn-success btn-sm quick-fix-btn" data-id="${escapeHtml(f.id)}">Auto-Fix</button>`
            : '<span class="mono-code">Manual</span>';

      return `<tr data-id="${escapeHtml(f.id)}">
        <td class="col-check"><input type="checkbox" class="row-check" data-id="${escapeHtml(f.id)}" ${checked} /></td>
        <td><span class="sev-pill sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span></td>
        <td class="mono-code">${escapeHtml(f.ruleId)}</td>
        <td>${escapeHtml(f.domainLabel)}</td>
        <td>
          <div><strong>${escapeHtml(f.title)}</strong></div>
          <div class="loc-sub">${escapeHtml(f.relativePath)}:${f.line}</div>
        </td>
        <td><span class="state-snippet" title="${escapeHtml(f.currentState)}">${escapeHtml(f.currentState)}</span></td>
        <td>${actionLabel}</td>
      </tr>`;
    })
    .join('');

  tbody.querySelectorAll('.row-check').forEach((cb) => {
    cb.addEventListener('click', (e) => e.stopPropagation());
    cb.addEventListener('change', (e) => {
      const id = e.target.dataset.id;
      if (e.target.checked) state.selectedIds.add(id);
      else state.selectedIds.delete(id);
      updateSelectionControls();
    });
  });

  tbody.querySelectorAll('.quick-fix-btn').forEach((btn) => {
    btn.addEventListener('click', async (e) => {
      e.stopPropagation();
      await applyFixIds([btn.dataset.id]);
    });
  });

  tbody.querySelectorAll('tr[data-id]').forEach((row) => {
    row.addEventListener('click', () => openInspector(row.dataset.id));
  });

  updateSelectionControls();
}

function renderScanResult(scan) {
  state.scan = scan;
  state.selectedIds.clear();

  const { summary } = scan;
  renderScoreGauge(summary.score, summary.posture);
  $('scanMeta').textContent = `${scan.filesScanned} files scanned in ${scan.durationMs}ms`;
  $('kpiCritical').textContent = String(summary.bySeverity.critical);
  $('kpiHigh').textContent = String(summary.bySeverity.high);
  $('kpiMedLow').textContent = String(summary.bySeverity.medium + summary.bySeverity.low);
  $('kpiFixable').textContent = String(summary.autoFixableOpen);
  $('kpiFixed').textContent = String(summary.fixed);
  $('navOpenBadge').textContent = String(summary.open);
  $('navSnapBadge').textContent = String((scan.snapshots || []).length);
  $('fixAllBtn').disabled = summary.autoFixableOpen === 0;

  renderDomainStrip(summary);
  renderFindingsTable();
  renderSnapshots(scan.snapshots || []);
}

function renderSnapshots(snapshots) {
  const container = $('snapshotsList');
  if (!snapshots || snapshots.length === 0) {
    container.innerHTML =
      '<div class="snapshot-card">No remediation snapshots recorded yet. Apply a fix to create an automatic rollback point.</div>';
    return;
  }

  container.innerHTML = snapshots
    .map((s) => {
      const isRolledBack = Boolean(s.rolledBackAt);
      const statusBadge = isRolledBack
        ? `<span class="sev-pill sev-medium">Rolled Back (${escapeHtml(new Date(s.rolledBackAt).toLocaleTimeString())})</span>`
        : '<span class="sev-pill" style="background:rgba(16,185,129,0.2);color:#6ee7b7;border:1px solid rgba(16,185,129,0.4);">Active</span>';

      const items = (s.results || [])
        .map(
          (r) =>
            `<li><code class="mono-code">${escapeHtml(r.ruleId)}</code> <strong>${escapeHtml(r.relativePath)}</strong>: ${escapeHtml(r.summary)}</li>`
        )
        .join('');

      return `<div class="snapshot-card">
        <div class="snapshot-head">
          <div>
            <code class="mono-code">${escapeHtml(s.snapshotId)}</code>
            <span class="kpi-meta" style="margin-left:10px;">${escapeHtml(new Date(s.createdAt).toLocaleString())}</span>
          </div>
          <div style="display:flex;gap:8px;align-items:center;">
            ${statusBadge}
            ${
              isRolledBack
                ? ''
                : `<button class="btn btn-danger btn-sm rollback-btn" data-snap="${escapeHtml(s.snapshotId)}">Rollback Snapshot</button>`
            }
          </div>
        </div>
        <ul class="snapshot-items">${items}</ul>
      </div>`;
    })
    .join('');

  container.querySelectorAll('.rollback-btn').forEach((btn) => {
    btn.addEventListener('click', () => handleRollback(btn.dataset.snap));
  });
}

function renderRules() {
  const q = $('ruleSearchInput').value.trim().toLowerCase();
  const filtered = state.rules.filter((r) => {
    if (!q) return true;
    return `${r.id} ${r.title} ${r.cwe} ${r.cis} ${r.description}`.toLowerCase().includes(q);
  });

  $('rulesGrid').innerHTML = filtered
    .map(
      (r) => `<div class="rule-card">
        <div class="rule-card-top">
          <span class="rule-meta">${escapeHtml(r.id)} • ${escapeHtml(r.cwe)} • ${escapeHtml(r.cis)}</span>
          <span class="sev-pill sev-${escapeHtml(r.severity)}">${escapeHtml(r.severity)}</span>
        </div>
        <strong>${escapeHtml(r.title)}</strong>
        <div class="kpi-meta">${escapeHtml(r.description)}</div>
        <div class="kpi-meta" style="color:#6ee7b7;">Fix: ${escapeHtml(r.remediation)}</div>
      </div>`
    )
    .join('');
}

async function runScan() {
  const targetDir = $('targetDirInput').value.trim() || state.defaultTarget;
  $('scanBtn').disabled = true;
  $('scanBtn').textContent = 'Scanning...';
  try {
    const scan = await api('/api/scan', {
      method: 'POST',
      body: JSON.stringify({ targetDir, domain: 'all' })
    });
    state.targetDir = scan.targetDir;
    $('targetDirInput').value = scan.targetDir;
    renderScanResult(scan);
    toast(`Scan complete: ${scan.summary.open} open findings`, 'success');
  } catch (err) {
    toast(err.message, 'error');
  } finally {
    $('scanBtn').disabled = false;
    $('scanBtn').textContent = 'Run Scan';
  }
}

async function initDemoLab() {
  const targetDir = $('targetDirInput').value.trim() || state.defaultTarget;
  $('initLabBtn').disabled = true;
  try {
    const data = await api('/api/lab/init', {
      method: 'POST',
      body: JSON.stringify({ targetDir })
    });
    state.targetDir = data.scan.targetDir;
    $('targetDirInput').value = data.scan.targetDir;
    renderScanResult(data.scan);
    toast(`Vulnerable lab reset (${data.labInfo.filesCreated} files)`, 'success');
  } catch (err) {
    toast(err.message, 'error');
  } finally {
    $('initLabBtn').disabled = false;
  }
}

async function applyFixIds(findingIds, fixAll = false) {
  const targetDir = $('targetDirInput').value.trim() || state.defaultTarget;
  try {
    const data = await api('/api/fix', {
      method: 'POST',
      body: JSON.stringify({ targetDir, findingIds, fixAll })
    });
    renderScanResult(data.scan);
    closeInspector();
    const count = data.remediation.appliedCount;
    toast(`Applied ${count} fix${count === 1 ? '' : 'es'} (snapshot saved)`, 'success');
  } catch (err) {
    toast(err.message, 'error');
  }
}

async function handleRollback(snapshotId) {
  const targetDir = $('targetDirInput').value.trim() || state.defaultTarget;
  try {
    const data = await api('/api/rollback', {
      method: 'POST',
      body: JSON.stringify({ targetDir, snapshotId })
    });
    renderScanResult(data.scan);
    toast(`Rolled back ${snapshotId}`, 'success');
  } catch (err) {
    toast(err.message, 'error');
  }
}

async function openInspector(findingId) {
  const targetDir = $('targetDirInput').value.trim() || state.defaultTarget;
  try {
    const { finding, preview } = await api('/api/preview', {
      method: 'POST',
      body: JSON.stringify({ targetDir, findingId })
    });
    state.activeFinding = finding;

    $('drawerBadges').innerHTML = `
      <span class="sev-pill sev-${escapeHtml(finding.severity)}">${escapeHtml(finding.severity)}</span>
      <span class="mono-code">${escapeHtml(finding.ruleId)}</span>
      ${finding.cwe ? `<span class="mono-code">${escapeHtml(finding.cwe)}</span>` : ''}
      ${finding.cis ? `<span class="mono-code">${escapeHtml(finding.cis)}</span>` : ''}
    `;
    $('drawerTitle').textContent = finding.title;
    $('drawerPath').textContent = `${finding.relativePath}:${finding.line}`;
    $('drawerDesc').textContent = finding.description;
    $('drawerRec').textContent = finding.recommendation;
    $('drawerCurrent').textContent = finding.currentState;
    $('drawerTarget').textContent = finding.targetState;

    const diffLines = preview.diff || [];
    if (diffLines.length === 0) {
      $('drawerDiff').innerHTML = '<div class="diff-line diff-context">No text changes previewed.</div>';
    } else {
      $('drawerDiff').innerHTML = diffLines
        .map((line) => {
          const prefix = line.type === 'add' ? '+ ' : line.type === 'remove' ? '- ' : line.type === 'hunk' ? '' : '  ';
          return `<div class="diff-line diff-${escapeHtml(line.type)}">${escapeHtml(prefix + line.text)}</div>`;
        })
        .join('');
    }

    $('drawerFixBtn').disabled = !finding.autoFixable || finding.status === 'fixed';
    $('drawerIgnoreBtn').textContent = finding.status === 'ignored' ? 'Reopen Finding' : 'Ignore Finding';

    $('drawerBackdrop').classList.remove('hidden');
    $('inspectorDrawer').classList.remove('hidden');
  } catch (err) {
    toast(err.message, 'error');
  }
}

function closeInspector() {
  state.activeFinding = null;
  $('drawerBackdrop').classList.add('hidden');
  $('inspectorDrawer').classList.add('hidden');
}

async function analyzeSnippet() {
  const type = $('snippetType').value;
  const content = $('snippetInput').value;
  try {
    const res = await api('/api/analyze-snippet', {
      method: 'POST',
      body: JSON.stringify({ type, content })
    });
    $('snippetOutput').textContent = res.fixedContent;
    if (res.findings.length === 0) {
      $('snippetFindings').innerHTML =
        '<div class="mini-finding"><strong>No misconfigurations detected.</strong><span class="sev-pill" style="background:rgba(16,185,129,0.2);color:#6ee7b7;">Clean</span></div>';
    } else {
      $('snippetFindings').innerHTML = res.findings
        .map(
          (f) => `<div class="mini-finding">
            <div>
              <span class="sev-pill sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
              <strong style="margin-left:8px;">${escapeHtml(f.ruleId)}: ${escapeHtml(f.title)}</strong>
              <div class="kpi-meta" style="margin-top:4px;">${escapeHtml(f.description)}</div>
            </div>
            <span class="mono-code">${escapeHtml(f.cwe)}</span>
          </div>`
        )
        .join('');
    }
  } catch (err) {
    toast(err.message, 'error');
  }
}

async function triggerExport(format) {
  const targetDir = encodeURIComponent($('targetDirInput').value.trim() || state.defaultTarget);
  try {
    const res = await fetch(`/api/export?targetDir=${targetDir}&format=${format}`);
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      throw new Error(errData.error || `Export failed (HTTP ${res.status})`);
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `permguard-report.${format}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    toast(`Exported permguard-report.${format}`, 'success');
  } catch (err) {
    toast(err.message, 'error');
  }
}

async function bootstrap() {
  const health = await api('/api/health');
  state.defaultTarget = health.defaultTarget;
  state.projectRoot = health.projectRoot;
  state.targetDir = health.defaultTarget;
  $('targetDirInput').value = health.defaultTarget;
  $('platformBadge').textContent = `${health.platform} • Node ${health.nodeVersion}`;

  const rulesData = await api('/api/rules');
  state.rules = rulesData.rules;
  renderRules();

  // Load initial sample snippet
  $('snippetInput').value = SAMPLE_SNIPPETS.iam_json;
  await analyzeSnippet();

  // Wire navigation
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  // Wire topbar actions
  $('targetDirInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') runScan();
  });
  $('scanBtn').addEventListener('click', runScan);
  $('initLabBtn').addEventListener('click', initDemoLab);

  // Upload files / folder & drag-and-drop
  const handleFileListUpload = async (fileList) => {
    const items = [...(fileList || [])];
    if (items.length === 0) return;

    const skippedDirs = ['/node_modules/', '/.git/objects/', '/.permguard-backups/'];
    const payloadFiles = [];
    for (const file of items.slice(0, 200)) {
      const rel = file.webkitRelativePath || file.name;
      const normRel = rel.replace(/\\/g, '/');
      if (skippedDirs.some((d) => normRel.includes(d))) continue;
      if (file.size > 1024 * 1024) continue;
      const content = await file.text();
      payloadFiles.push({ relativePath: normRel, content });
    }

    if (payloadFiles.length === 0) {
      toast('No readable config files found in selection.', 'error');
      return;
    }

    try {
      const data = await api('/api/upload-scan', {
        method: 'POST',
        body: JSON.stringify({ files: payloadFiles })
      });
      state.targetDir = data.scan.targetDir;
      $('targetDirInput').value = data.scan.targetDir;
      renderScanResult(data.scan);
      toast(`Uploaded ${data.filesUploaded} file(s): ${data.scan.summary.open} findings`, 'success');
    } catch (err) {
      toast(err.message, 'error');
    }
  };

  $('uploadFilesBtn').addEventListener('click', () => {
    $('uploadFilesInput').value = '';
    $('uploadFilesInput').click();
  });
  $('uploadFolderBtn').addEventListener('click', () => {
    $('uploadFolderInput').value = '';
    $('uploadFolderInput').click();
  });
  $('uploadFilesInput').addEventListener('change', (e) => handleFileListUpload(e.target.files));
  $('uploadFolderInput').addEventListener('change', (e) => handleFileListUpload(e.target.files));

  const dropZone = $('dropZone');
  dropZone.addEventListener('click', () => {
    $('uploadFilesInput').value = '';
    $('uploadFilesInput').click();
  });
  dropZone.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropZone.classList.add('drag-over');
  });
  dropZone.addEventListener('dragleave', () => dropZone.classList.remove('drag-over'));
  dropZone.addEventListener('drop', (e) => {
    e.preventDefault();
    dropZone.classList.remove('drag-over');
    handleFileListUpload(e.dataTransfer?.files);
  });
  $('presetLabBtn').addEventListener('click', () => {
    $('targetDirInput').value = state.defaultTarget;
    runScan();
  });
  $('presetSelfBtn').addEventListener('click', () => {
    $('targetDirInput').value = state.projectRoot;
    runScan();
  });
  $('fixAllBtn').addEventListener('click', () => applyFixIds([], true));
  $('fixSelectedBtn').addEventListener('click', () => applyFixIds([...state.selectedIds], false));

  $('exportMdBtn').addEventListener('click', () => triggerExport('md'));
  $('exportHtmlBtn').addEventListener('click', () => triggerExport('html'));
  $('exportJsonBtn').addEventListener('click', () => triggerExport('json'));

  // Wire filters
  ['searchInput', 'domainFilter', 'severityFilter', 'statusFilter'].forEach((id) => {
    $(id).addEventListener('input', () => {
      renderFindingsTable();
      if (state.scan) renderDomainStrip(state.scan.summary);
    });
  });

  $('selectAllCheckbox').addEventListener('change', (e) => {
    const visible = getFilteredFindings();
    if (e.target.checked) visible.forEach((f) => state.selectedIds.add(f.id));
    else visible.forEach((f) => state.selectedIds.delete(f.id));
    renderFindingsTable();
  });

  // Drawer events
  $('closeDrawerBtn').addEventListener('click', closeInspector);
  $('drawerBackdrop').addEventListener('click', closeInspector);
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') closeInspector();
  });

  $('drawerFixBtn').addEventListener('click', () => {
    if (state.activeFinding) applyFixIds([state.activeFinding.id]);
  });

  $('drawerDownloadBtn').addEventListener('click', async () => {
    if (!state.activeFinding) return;
    const targetDir = encodeURIComponent($('targetDirInput').value.trim() || state.defaultTarget);
    const rel = encodeURIComponent(state.activeFinding.relativePath);
    try {
      const res = await fetch(`/api/download-file?targetDir=${targetDir}&relativePath=${rel}`);
      if (!res.ok) throw new Error('Could not download file');
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = state.activeFinding.relativePath.split('/').pop() || 'config.txt';
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('drawerIgnoreBtn').addEventListener('click', async () => {
    if (!state.activeFinding) return;
    const targetDir = $('targetDirInput').value.trim() || state.defaultTarget;
    const ignored = state.activeFinding.status !== 'ignored';
    try {
      const data = await api('/api/ignore', {
        method: 'POST',
        body: JSON.stringify({ targetDir, findingId: state.activeFinding.id, ignored })
      });
      renderScanResult(data.scan);
      closeInspector();
      toast(ignored ? 'Finding ignored' : 'Finding reopened', 'info');
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  // Sandbox events
  const detectSnippetType = (filename, content) => {
    const lower = filename.toLowerCase();
    if (lower.includes('dockerfile')) return 'dockerfile';
    if (lower.includes('docker-compose')) return 'docker_compose';
    if (lower.endsWith('.tf')) return 'terraform';
    if (lower.endsWith('.npmrc') || lower.endsWith('.pypirc')) return 'npmrc';
    if (lower.endsWith('.yaml') || lower.endsWith('.yml')) {
      return /services\s*:/i.test(content) && !/apiVersion\s*:/i.test(content) ? 'docker_compose' : 'kubernetes';
    }
    return 'iam_json';
  };

  $('uploadSnippetBtn').addEventListener('click', () => {
    $('snippetFileInput').value = '';
    $('snippetFileInput').click();
  });
  $('snippetFileInput').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    $('snippetType').value = detectSnippetType(file.name, text);
    $('snippetInput').value = text;
    await analyzeSnippet();
    toast(`Loaded & analyzed ${file.name}`, 'success');
  });

  $('downloadFixedBtn').addEventListener('click', () => {
    const fixed = $('snippetOutput').textContent || '';
    const extMap = {
      iam_json: 'policy.fixed.json',
      terraform: 'main.fixed.tf',
      kubernetes: 'rbac.fixed.yaml',
      dockerfile: 'Dockerfile.fixed',
      docker_compose: 'docker-compose.fixed.yml',
      npmrc: 'npmrc.fixed'
    };
    const filename = extMap[$('snippetType').value] || 'config.fixed.txt';
    const blob = new Blob([fixed], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    toast(`Downloaded ${filename}`, 'success');
  });

  $('snippetType').addEventListener('change', () => {
    $('snippetInput').value = SAMPLE_SNIPPETS[$('snippetType').value] || '';
    analyzeSnippet();
  });
  $('loadSampleSnippetBtn').addEventListener('click', () => {
    $('snippetInput').value = SAMPLE_SNIPPETS[$('snippetType').value] || '';
    analyzeSnippet();
  });
  $('analyzeSnippetBtn').addEventListener('click', analyzeSnippet);
  $('copyFixedBtn').addEventListener('click', async () => {
    const text = $('snippetOutput').textContent || '';
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const tmp = document.createElement('textarea');
        tmp.value = text;
        document.body.appendChild(tmp);
        tmp.select();
        document.execCommand('copy');
        tmp.remove();
      }
      toast('Copied hardened output', 'success');
    } catch (err) {
      toast('Copy failed: ' + err.message, 'error');
    }
  });

  // Rules & history
  $('ruleSearchInput').addEventListener('input', renderRules);
  $('refreshHistoryBtn').addEventListener('click', runScan);

  // Run initial scan immediately on load
  await runScan();
}

bootstrap().catch((err) => toast(err.message, 'error'));
