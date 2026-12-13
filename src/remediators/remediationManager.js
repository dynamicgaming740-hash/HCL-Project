import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { applyTextTransform } from './transformEngine.js';
import { computeLineDiff, compactDiff } from './diffUtil.js';

const execFileAsync = promisify(execFile);

const BACKUP_DIR_NAME = '.permguard-backups';

function getBackupRoot(targetDir) {
  return path.join(path.resolve(targetDir), BACKUP_DIR_NAME);
}

/**
 * Generate a safe before/after preview for a single finding without modifying disk.
 */
export async function previewFindingFix(finding) {
  if (!finding.autoFixable) {
    return {
      findingId: finding.id,
      canPreview: false,
      mode: 'manual',
      actionSummary: finding.recommendation,
      diff: []
    };
  }

  if (finding.fixStrategy === 'restrict_file_acl') {
    const user = os.userInfo().username || 'CURRENT_USER';
    const isDir = Boolean(finding.fixMeta?.isDirectory);
    const grantPerm = isDir ? '(OI)(CI)(F)' : '(F)';
    const command =
      process.platform === 'win32'
        ? `icacls "${finding.relativePath}" /inheritance:r /grant:r "${user}:${grantPerm}"`
        : `chmod ${isDir ? '0700' : '0600'} "${finding.relativePath}"`;

    return {
      findingId: finding.id,
      canPreview: true,
      mode: 'acl',
      actionSummary: `Restrict OS ${isDir ? 'directory' : 'file'} permissions on ${finding.relativePath}`,
      command,
      before: finding.currentState,
      after: finding.targetState,
      diff: [
        { type: 'remove', oldLine: 1, newLine: null, text: finding.currentState },
        { type: 'add', oldLine: null, newLine: 1, text: `${finding.targetState} (${command})` }
      ]
    };
  }

  let before = '';
  let fileExists = true;
  try {
    before = await fs.readFile(finding.filePath, 'utf8');
  } catch {
    fileExists = false;
  }

  const { transformed: after, changed } = applyTextTransform(before, finding);
  const fullDiff = computeLineDiff(before, after);
  const diff = compactDiff(fullDiff, 3);

  return {
    findingId: finding.id,
    canPreview: true,
    mode: 'text',
    fileExists,
    changed,
    actionSummary: `Update ${finding.relativePath} using ${finding.fixStrategy}`,
    before,
    after,
    diff
  };
}

/**
 * Apply OS-level ACL restriction (Windows icacls or POSIX chmod 0600).
 */
async function applyFileAclFix(filePath, backupDir, relPath, isDirectory = false) {
  if (process.platform === 'win32') {
    const safeName = relPath.replace(/[^a-zA-Z0-9._-]/g, '_') + '.acl';
    const aclBackupPath = path.join(backupDir, safeName);

    // Save exact Windows DACL before modifying so rollback restores 100% faithfully
    await execFileAsync('icacls', [filePath, '/save', aclBackupPath], { timeout: 5000 });

    const user = os.userInfo().username;
    const grantSpec = isDirectory ? `${user}:(OI)(CI)(F)` : `${user}:(F)`;
    await execFileAsync('icacls', [filePath, '/inheritance:r', '/grant:r', grantSpec], {
      timeout: 5000
    });

    return {
      type: 'windows_acl',
      aclBackupFile: safeName,
      isDirectory,
      summary: `Restricted Windows ACL on ${isDirectory ? 'directory' : 'file'} ${relPath} exclusively to ${user} (${isDirectory ? '(OI)(CI)(F)' : '(F)'})`
    };
  }

  const st = await fs.stat(filePath);
  const originalMode = st.mode & 0o777;
  const targetMode = isDirectory ? 0o700 : 0o600;
  await fs.chmod(filePath, targetMode);
  return {
    type: 'posix_mode',
    originalMode,
    isDirectory,
    summary: `Changed POSIX mode on ${relPath} from 0${originalMode.toString(8)} to 0${targetMode.toString(8)}`
  };
}

/**
 * Apply auto-remediation to one or more findings, creating an atomic backup snapshot for rollback.
 */
export async function applyRemediations(targetDir, findings, options = {}) {
  const absDir = path.resolve(targetDir);
  const dryRun = Boolean(options.dryRun);
  const fixable = findings.filter((f) => f.autoFixable && f.status !== 'fixed');

  if (fixable.length === 0) {
    return {
      snapshotId: null,
      dryRun,
      appliedCount: 0,
      results: [],
      message: 'No open auto-fixable findings selected.'
    };
  }

  const snapshotId = `snap-${new Date().toISOString().replace(/[:.]/g, '-')}-${crypto.randomBytes(3).toString('hex')}`;
  const backupRoot = getBackupRoot(absDir);
  const snapshotDir = path.join(backupRoot, snapshotId);

  if (!dryRun) {
    await fs.mkdir(snapshotDir, { recursive: true });
  }

  const manifest = {
    snapshotId,
    targetDir: absDir,
    createdAt: new Date().toISOString(),
    rolledBackAt: null,
    findingIds: [],
    backups: [],
    results: []
  };

  // Group text transforms by filePath so multiple findings on the same file compose cleanly!
  const aclFindings = fixable.filter((f) => f.fixStrategy === 'restrict_file_acl');
  const textFindings = fixable.filter((f) => f.fixStrategy !== 'restrict_file_acl');

  const fileGroups = new Map();
  for (const f of textFindings) {
    if (!fileGroups.has(f.filePath)) fileGroups.set(f.filePath, []);
    fileGroups.get(f.filePath).push(f);
  }

  // 1. Apply text/config remediations grouped by file
  for (const [filePath, group] of fileGroups.entries()) {
    const relPath = group[0].relativePath;
    let existed = true;
    let originalContent = '';
    try {
      originalContent = await fs.readFile(filePath, 'utf8');
    } catch {
      existed = false;
    }

    let currentContent = originalContent;
    const appliedRules = [];
    for (const f of group) {
      const res = applyTextTransform(currentContent, f);
      if (res.changed) {
        currentContent = res.transformed;
        appliedRules.push(f.ruleId);
        manifest.findingIds.push(f.id);
        manifest.results.push({
          findingId: f.id,
          ruleId: f.ruleId,
          relativePath: relPath,
          status: 'fixed',
          summary: `Applied ${f.fixStrategy}`
        });
      } else {
        manifest.results.push({
          findingId: f.id,
          ruleId: f.ruleId,
          relativePath: relPath,
          status: 'unchanged',
          summary: 'Pattern already remediated or not matched'
        });
      }
    }

    if (currentContent !== originalContent && !dryRun) {
      const backupFileName = relPath.replace(/[^a-zA-Z0-9._-]/g, '_') + '.bak';
      if (existed) {
        await fs.writeFile(path.join(snapshotDir, backupFileName), originalContent, 'utf8');
      }
      await fs.mkdir(path.dirname(filePath), { recursive: true });
      await fs.writeFile(filePath, currentContent, 'utf8');

      manifest.backups.push({
        type: 'file_content',
        filePath,
        relativePath: relPath,
        existed,
        backupFile: existed ? backupFileName : null,
        rulesApplied: appliedRules
      });
    }
  }

  // 2. Apply OS-level ACL remediations
  for (const f of aclFindings) {
    if (dryRun) {
      manifest.findingIds.push(f.id);
      manifest.results.push({
        findingId: f.id,
        ruleId: f.ruleId,
        relativePath: f.relativePath,
        status: 'dry_run',
        summary: `Would restrict file ACL on ${f.relativePath}`
      });
      continue;
    }

    try {
      const aclRes = await applyFileAclFix(
        f.filePath,
        snapshotDir,
        f.relativePath,
        Boolean(f.fixMeta?.isDirectory)
      );
      manifest.findingIds.push(f.id);
      manifest.backups.push({
        ...aclRes,
        filePath: f.filePath,
        relativePath: f.relativePath
      });
      manifest.results.push({
        findingId: f.id,
        ruleId: f.ruleId,
        relativePath: f.relativePath,
        status: 'fixed',
        summary: aclRes.summary
      });
    } catch (err) {
      manifest.results.push({
        findingId: f.id,
        ruleId: f.ruleId,
        relativePath: f.relativePath,
        status: 'error',
        summary: err.message
      });
    }
  }

  const appliedCount = manifest.results.filter((r) => r.status === 'fixed' || r.status === 'dry_run').length;

  if (!dryRun && manifest.backups.length > 0) {
    await fs.writeFile(
      path.join(snapshotDir, 'manifest.json'),
      JSON.stringify(manifest, null, 2),
      'utf8'
    );
  } else if (!dryRun && manifest.backups.length === 0) {
    await fs.rm(snapshotDir, { recursive: true, force: true }).catch(() => {});
  }

  return {
    snapshotId: manifest.backups.length > 0 && !dryRun ? snapshotId : null,
    dryRun,
    appliedCount,
    results: manifest.results
  };
}

/**
 * List all remediation snapshots stored for targetDir.
 */
export async function listSnapshots(targetDir) {
  const backupRoot = getBackupRoot(targetDir);
  let entries = [];
  try {
    entries = await fs.readdir(backupRoot, { withFileTypes: true });
  } catch {
    return [];
  }

  const snapshots = [];
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    const manifestPath = path.join(backupRoot, entry.name, 'manifest.json');
    try {
      const raw = await fs.readFile(manifestPath, 'utf8');
      snapshots.push(JSON.parse(raw));
    } catch {
      // skip invalid
    }
  }

  snapshots.sort((a, b) => (b.createdAt || '').localeCompare(a.createdAt || ''));
  return snapshots;
}

/**
 * Rollback a remediation snapshot, restoring original file contents & OS ACLs.
 */
export async function rollbackSnapshot(targetDir, snapshotId) {
  const absDir = path.resolve(targetDir);
  const snapshotDir = path.join(getBackupRoot(absDir), snapshotId);
  const manifestPath = path.join(snapshotDir, 'manifest.json');

  const raw = await fs.readFile(manifestPath, 'utf8').catch(() => null);
  if (!raw) {
    throw new Error(`Snapshot not found: ${snapshotId}`);
  }

  const manifest = JSON.parse(raw);
  if (manifest.rolledBackAt) {
    throw new Error(`Snapshot ${snapshotId} has already been rolled back at ${manifest.rolledBackAt}`);
  }

  const restored = [];
  for (const item of manifest.backups) {
    if (item.type === 'file_content') {
      if (item.existed && item.backupFile) {
        const original = await fs.readFile(path.join(snapshotDir, item.backupFile), 'utf8');
        await fs.writeFile(item.filePath, original, 'utf8');
        restored.push({ relativePath: item.relativePath, action: 'restored_content' });
      } else if (!item.existed) {
        await fs.rm(item.filePath, { force: true });
        restored.push({ relativePath: item.relativePath, action: 'removed_created_file' });
      }
    } else if (item.type === 'windows_acl' && process.platform === 'win32') {
      const aclFile = path.join(snapshotDir, item.aclBackupFile);
      const parentDir = path.dirname(item.filePath);
      await execFileAsync('icacls', [parentDir, '/restore', aclFile], { timeout: 5000 });
      restored.push({ relativePath: item.relativePath, action: 'restored_windows_acl' });
    } else if (item.type === 'posix_mode' && process.platform !== 'win32') {
      await fs.chmod(item.filePath, item.originalMode);
      restored.push({ relativePath: item.relativePath, action: 'restored_posix_mode' });
    }
  }

  manifest.rolledBackAt = new Date().toISOString();
  await fs.writeFile(manifestPath, JSON.stringify(manifest, null, 2), 'utf8');

  return {
    snapshotId,
    rolledBackAt: manifest.rolledBackAt,
    restored
  };
}

/**
 * Fix all findings in a raw snippet (for the interactive Policy Analyzer in UI).
 */
export function fixSnippetContent(content, findings) {
  let updated = content;
  for (const f of findings) {
    if (f.autoFixable) {
      const res = applyTextTransform(updated, f);
      updated = res.transformed;
    }
  }
  return updated;
}
