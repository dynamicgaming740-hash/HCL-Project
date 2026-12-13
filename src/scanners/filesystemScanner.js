import fs from 'node:fs/promises';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createFinding, DOMAIN, SEVERITY } from '../core/models.js';
import { findLineNumber, walkDirectories } from '../core/fileWalker.js';

const execFileAsync = promisify(execFile);

const SENSITIVE_NAME_RE =
  /^(\.env(\..+)?|id_rsa|id_ed25519|id_ecdsa|id_dsa|credentials\.json|secrets?\.(json|ya?ml|toml|env))$/i;
const SENSITIVE_EXT_RE = /\.(pem|key|p12|pfx|jks)$/i;
const SENSITIVE_DIR_RE = /^(\.ssh|\.aws|\.kube|secrets?|keys?|certs?|credentials?|private)$/i;
const SCRIPT_EXT_RE = /\.(sh|bash|zsh|ps1|cmd|bat|ya?ml)$/i;

const BROAD_WIN_PRINCIPALS = [
  'everyone',
  'builtin\\users',
  'nt authority\\authenticated users',
  'authenticated users',
  'users'
];

export function isSensitiveFile(fileName) {
  if (SENSITIVE_NAME_RE.test(fileName)) return true;
  if (SENSITIVE_EXT_RE.test(fileName)) return true;
  return false;
}

/**
 * Inspect Windows ACLs using icacls (gracefully degrades on non-Windows).
 */
async function inspectWindowsAcl(filePath) {
  if (process.platform !== 'win32') return null;
  try {
    const { stdout } = await execFileAsync('icacls', [filePath], { timeout: 3000 });
    const lines = stdout
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);

    const broadEntries = [];
    for (let idx = 0; idx < lines.length; idx++) {
      let line = lines[idx];
      // Skip summary line like "Successfully processed 1 files..."
      if (/^Successfully processed/i.test(line)) continue;
      // On the first line, icacls prefixes the target path before the first principal
      if (idx === 0 && line.toLowerCase().startsWith(filePath.toLowerCase())) {
        line = line.slice(filePath.length).trim();
      }
      const lower = line.toLowerCase();
      for (const principal of BROAD_WIN_PRINCIPALS) {
        if (lower.startsWith(`${principal}:`) || lower.includes(`\\${principal}:`) || lower.includes(` ${principal}:`)) {
          // Check if permission mask includes (F), (M), (RX), (R), (W), etc.
          const permMatch = line.match(/:\s*(.*)$/);
          const permStr = permMatch ? permMatch[1].trim() : line;
          // Ignore deny rules, flag allow rules for broad principals
          if (!/\(DENY\)/i.test(permStr) && /\((F|M|W|R|RX)\)/i.test(permStr)) {
            broadEntries.push({ principal, entry: line, perms: permStr });
          }
          break;
        }
      }
    }
    return { raw: stdout, broadEntries };
  } catch {
    return null;
  }
}

/**
 * Inspect POSIX mode bits on Unix-like systems.
 */
async function inspectPosixMode(filePath) {
  if (process.platform === 'win32') return null;
  try {
    const st = await fs.stat(filePath);
    const mode = st.mode & 0o777;
    return {
      mode,
      octal: '0' + mode.toString(8),
      groupOrOtherReadable: (mode & 0o077) !== 0,
      worldWritable: (mode & 0o002) !== 0
    };
  } catch {
    return null;
  }
}

/**
 * Check if .gitignore covers sensitive files present in workspace.
 */
function checkGitignoreCoverage(gitignoreContent, sensitiveRelPaths) {
  if (sensitiveRelPaths.length === 0) return [];
  const lines = (gitignoreContent || '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'));

  const uncovered = [];
  for (const rel of sensitiveRelPaths) {
    const base = path.basename(rel);
    const covered = lines.some((pattern) => {
      const p = pattern.replace(/^\//, '');
      if (p === base || p === rel) return true;
      if (p === '.env*' && base.startsWith('.env')) return true;
      if (p === '*.pem' && base.endsWith('.pem')) return true;
      if (p === '*.key' && base.endsWith('.key')) return true;
      if (p === '*.p12' && base.endsWith('.p12')) return true;
      if (p === '*.pfx' && base.endsWith('.pfx')) return true;
      if (p.endsWith('/') && rel.startsWith(p)) return true;
      return false;
    });
    if (!covered) uncovered.push(rel);
  }
  return uncovered;
}

export async function scanFilesystem(rootDir, files) {
  const findings = [];
  const sensitiveRelPaths = [];
  let gitignoreFile = null;

  // 0. Inspect directories using OS built-in permission tools (icacls / stat)
  const dirs = await walkDirectories(rootDir);
  for (const dir of dirs) {
    const isSensitiveDir = SENSITIVE_DIR_RE.test(dir.name);
    if (process.platform === 'win32') {
      const aclInfo = await inspectWindowsAcl(dir.dirPath);
      if (aclInfo && aclInfo.broadEntries.length > 0) {
        // Flag any folder granting Everyone/Users Full/Modify/Write, or any sensitive folder with broad read
        const excessiveEntries = aclInfo.broadEntries.filter(
          (e) => isSensitiveDir || /\((F|M|W)\)/i.test(e.perms) || e.principal === 'everyone'
        );
        if (excessiveEntries.length > 0) {
          const principals = [...new Set(excessiveEntries.map((e) => e.principal))].join(', ');
          findings.push(
            createFinding({
              ruleId: 'FS-001',
              title: `Excessive OS ACL on Directory (${dir.relativePath}/)`,
              domain: DOMAIN.FILESYSTEM,
              severity: isSensitiveDir ? SEVERITY.CRITICAL : SEVERITY.HIGH,
              filePath: dir.dirPath,
              relativePath: dir.relativePath,
              line: 1,
              locator: 'windows-dir-acl',
              description: `Directory "${dir.relativePath}/" grants excessive Windows ACL access to (${principals}) via built-in icacls inspection.`,
              recommendation: 'Disable ACL inheritance and grant (OI)(CI)(F) exclusively to the owning user.',
              currentState: excessiveEntries.map((e) => e.entry).join(' | '),
              targetState: 'Owner-only directory ACL (inheritance disabled, (OI)(CI)(F) for owner)',
              cwe: 'CWE-732',
              cis: 'CIS-FS-1.1',
              autoFixable: true,
              fixStrategy: 'restrict_file_acl',
              fixMeta: { isDirectory: true, rawAcl: aclInfo.raw }
            })
          );
        }
      }
    } else {
      const posix = await inspectPosixMode(dir.dirPath);
      if (posix && (posix.worldWritable || (isSensitiveDir && posix.groupOrOtherReadable))) {
        findings.push(
          createFinding({
            ruleId: 'FS-001',
            title: `Excessive POSIX Mode (${posix.octal}) on Directory (${dir.relativePath}/)`,
            domain: DOMAIN.FILESYSTEM,
            severity: isSensitiveDir ? SEVERITY.CRITICAL : SEVERITY.HIGH,
            filePath: dir.dirPath,
            relativePath: dir.relativePath,
            line: 1,
            locator: 'posix-dir-mode',
            description: `Directory "${dir.relativePath}/" has overly permissive mode ${posix.octal}.`,
            recommendation: 'Restrict directory mode to 0700.',
            currentState: `mode ${posix.octal}`,
            targetState: 'mode 0700',
            cwe: 'CWE-732',
            cis: 'CIS-FS-1.1',
            autoFixable: true,
            fixStrategy: 'restrict_file_acl',
            fixMeta: { isDirectory: true, originalMode: posix.mode }
          })
        );
      }
    }
  }

  for (const file of files) {
    if (file.name === '.gitignore' && !file.relativePath.includes('/')) {
      gitignoreFile = file;
    }

    // 1. Sensitive file ACL / mode inspection
    if (isSensitiveFile(file.name)) {
      sensitiveRelPaths.push(file.relativePath);

      if (process.platform === 'win32') {
        const aclInfo = await inspectWindowsAcl(file.filePath);
        if (aclInfo && aclInfo.broadEntries.length > 0) {
          const principals = [...new Set(aclInfo.broadEntries.map((e) => e.principal))].join(', ');
          findings.push(
            createFinding({
              ruleId: 'FS-001',
              title: `Over-Permissive ACL on Sensitive File (${file.name})`,
              domain: DOMAIN.FILESYSTEM,
              severity: SEVERITY.CRITICAL,
              filePath: file.filePath,
              relativePath: file.relativePath,
              line: 1,
              locator: 'windows-acl',
              description: `Sensitive file "${file.relativePath}" grants access to broad Windows principals (${principals}).`,
              recommendation: 'Disable inheritance and grant Full Control exclusively to the current user account.',
              currentState: aclInfo.broadEntries.map((e) => e.entry).join(' | '),
              targetState: 'Explicit owner-only ACL (inheritance disabled, no Everyone/Users access)',
              cwe: 'CWE-732',
              cis: 'CIS-FS-1.1',
              autoFixable: true,
              fixStrategy: 'restrict_file_acl',
              fixMeta: { rawAcl: aclInfo.raw }
            })
          );
        }
      } else {
        const posix = await inspectPosixMode(file.filePath);
        if (posix && posix.groupOrOtherReadable) {
          findings.push(
            createFinding({
              ruleId: 'FS-001',
              title: `Over-Permissive File Mode (${posix.octal}) on ${file.name}`,
              domain: DOMAIN.FILESYSTEM,
              severity: SEVERITY.CRITICAL,
              filePath: file.filePath,
              relativePath: file.relativePath,
              line: 1,
              locator: 'posix-mode',
              description: `Sensitive file "${file.relativePath}" has mode ${posix.octal}, exposing it to group or world users.`,
              recommendation: 'Restrict mode to 0600 (owner read/write only).',
              currentState: `mode ${posix.octal}`,
              targetState: 'mode 0600',
              cwe: 'CWE-732',
              cis: 'CIS-FS-1.1',
              autoFixable: true,
              fixStrategy: 'restrict_file_acl',
              fixMeta: { originalMode: posix.mode }
            })
          );
        }
      }
    }

    // 2. World-writable permission commands in scripts / Dockerfiles / CI configs
    const isDockerfile = /^dockerfile/i.test(file.name);
    if (SCRIPT_EXT_RE.test(file.name) || isDockerfile) {
      let content = '';
      try {
        content = await fs.readFile(file.filePath, 'utf8');
      } catch {
        continue;
      }

      const chmodRegex = /\bchmod\s+(?:-R\s+)?(0?777|0?666|a\+rwx|ugo\+rwx|o\+w)\b/gi;
      let match;
      while ((match = chmodRegex.exec(content)) !== null) {
        const line = findLineNumber(content, match[0], match.index);
        const token = match[1];
        const suggested = /666/.test(token) ? '640' : '750';
        findings.push(
          createFinding({
            ruleId: 'FS-002',
            title: `World-Writable Permission Command (chmod ${token})`,
            domain: DOMAIN.FILESYSTEM,
            severity: SEVERITY.HIGH,
            filePath: file.filePath,
            relativePath: file.relativePath,
            line,
            locator: `chmod:${line}:${token}`,
            description: `Line ${line} in "${file.relativePath}" applies overly permissive world-writable permissions ("${match[0]}").`,
            recommendation: `Replace with least-privilege permissions (e.g., chmod ${suggested}).`,
            currentState: match[0],
            targetState: match[0].replace(token, suggested),
            cwe: 'CWE-732',
            cis: 'CIS-FS-2.4',
            autoFixable: true,
            fixStrategy: 'replace_chmod_777',
            fixMeta: { line, token, suggested }
          })
        );
      }
    }
  }

  // 3. Check .gitignore coverage for sensitive files
  if (sensitiveRelPaths.length > 0) {
    let gitignoreContent = '';
    const gitignorePath = gitignoreFile
      ? gitignoreFile.filePath
      : path.join(path.resolve(rootDir), '.gitignore');
    if (gitignoreFile) {
      try {
        gitignoreContent = await fs.readFile(gitignoreFile.filePath, 'utf8');
      } catch {
        gitignoreContent = '';
      }
    }
    const uncovered = checkGitignoreCoverage(gitignoreContent, sensitiveRelPaths);
    if (uncovered.length > 0) {
      findings.push(
        createFinding({
          ruleId: 'FS-003',
          title: `Sensitive Files Not Excluded in .gitignore (${uncovered.length} file${uncovered.length > 1 ? 's' : ''})`,
          domain: DOMAIN.FILESYSTEM,
          severity: SEVERITY.MEDIUM,
          filePath: gitignorePath,
          relativePath: '.gitignore',
          line: 1,
          locator: 'gitignore-coverage',
          description: `Sensitive secret/key files (${uncovered.join(', ')}) are not ignored by .gitignore and risk accidental exposure.`,
          recommendation: 'Add .env, .env.*, *.pem, *.key, id_rsa, and credentials.json to .gitignore.',
          currentState: gitignoreFile ? 'Missing secret ignore patterns' : 'No .gitignore file present',
          targetState: 'Standard secret exclusion rules added to .gitignore',
          cwe: 'CWE-200',
          cis: 'CIS-SCM-1.3',
          autoFixable: true,
          fixStrategy: 'update_gitignore',
          fixMeta: { uncovered }
        })
      );
    }
  }

  return findings;
}
