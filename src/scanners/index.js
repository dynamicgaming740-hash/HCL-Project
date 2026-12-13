import fs from 'node:fs/promises';
import path from 'node:path';
import { walkWorkspace } from '../core/fileWalker.js';
import { computeSummary, SEVERITY_RANK } from '../core/models.js';
import { scanFilesystem } from './filesystemScanner.js';
import { scanCloudIam, scanIamJsonContent, scanTerraformContent } from './cloudIamScanner.js';
import { scanKubernetes, scanKubernetesYamlContent } from './kubernetesScanner.js';
import {
  scanGitAndContainers,
  scanDockerfileContent,
  scanDockerComposeContent,
  scanGitAndAuthConfigs
} from './gitContainerScanner.js';

/**
 * Scan an entire workspace directory across all permission domains.
 */
export async function scanWorkspace(targetDir, options = {}) {
  const startedAt = Date.now();
  const absDir = path.resolve(targetDir);
  const stat = await fs.stat(absDir).catch(() => null);
  if (!stat || !stat.isDirectory()) {
    throw new Error(`Target directory does not exist: ${absDir}`);
  }

  const domainFilter = options.domain || 'all';
  const files = await walkWorkspace(absDir);

  const tasks = [];
  if (domainFilter === 'all' || domainFilter === 'filesystem') {
    tasks.push(scanFilesystem(absDir, files));
  }
  if (domainFilter === 'all' || domainFilter === 'cloud_iam') {
    tasks.push(scanCloudIam(files));
  }
  if (domainFilter === 'all' || domainFilter === 'kubernetes') {
    tasks.push(scanKubernetes(files));
  }
  if (domainFilter === 'all' || domainFilter === 'container_git') {
    tasks.push(scanGitAndContainers(files));
  }

  const nestedFindings = await Promise.all(tasks);
  let findings = nestedFindings.flat();

  // Deduplicate by finding ID
  const seen = new Set();
  findings = findings.filter((f) => {
    if (seen.has(f.id)) return false;
    seen.add(f.id);
    return true;
  });

  // Sort by severity descending, then file path
  findings.sort((a, b) => {
    const diff = (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
    if (diff !== 0) return diff;
    return a.relativePath.localeCompare(b.relativePath) || a.line - b.line;
  });

  const durationMs = Date.now() - startedAt;
  const summary = computeSummary(findings);

  return {
    targetDir: absDir,
    scannedAt: new Date().toISOString(),
    durationMs,
    filesScanned: files.length,
    summary,
    findings
  };
}

/**
 * Scan a raw text snippet (for the interactive Policy Analyzer in UI).
 */
export function scanSnippet(type, content) {
  const virtualName = {
    iam_json: 'policy.json',
    terraform: 'main.tf',
    kubernetes: 'rbac.yaml',
    dockerfile: 'Dockerfile',
    docker_compose: 'docker-compose.yml',
    npmrc: '.npmrc'
  }[type] || 'policy.json';

  if (type === 'iam_json') {
    return scanIamJsonContent(content, virtualName, virtualName);
  }
  if (type === 'terraform') {
    return scanTerraformContent(content, virtualName, virtualName);
  }
  if (type === 'kubernetes') {
    return scanKubernetesYamlContent(content, virtualName, virtualName);
  }
  if (type === 'dockerfile') {
    return scanDockerfileContent(content, virtualName, virtualName);
  }
  if (type === 'docker_compose') {
    return scanDockerComposeContent(content, virtualName, virtualName);
  }
  if (type === 'npmrc') {
    return scanGitAndAuthConfigs(content, virtualName, virtualName, '.npmrc');
  }
  return [];
}
