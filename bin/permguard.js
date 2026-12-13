#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  scanWorkspace,
  applyRemediations,
  listSnapshots,
  rollbackSnapshot,
  generateVulnerableLab,
  exportAsJson,
  exportAsMarkdown,
  exportAsHtml,
  startServer
} from '../src/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PROJECT_ROOT = path.resolve(__dirname, '..');

function parseArgs(argv) {
  const args = { _: [], flags: {} };
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        args.flags[key] = true;
      } else {
        args.flags[key] = next;
        i++;
      }
    } else {
      args._.push(token);
    }
  }
  return args;
}

function printUsage() {
  console.log(`
PermGuard CLI — Permission Misconfiguration Identification & Correction

Usage:
  permguard scan [dir] [--domain all|filesystem|cloud_iam|kubernetes|container_git] [--json]
  permguard fix [dir] [--all] [--id <findingId>] [--dry-run]
  permguard rollback <snapshotId> [--dir <dir>]
  permguard snapshots [dir]
  permguard report [dir] [--format md|json|html] [--out <file>]
  permguard init-lab [dir]
  permguard serve [--port 4310]
`);
}

async function main() {
  const { _, flags } = parseArgs(process.argv.slice(2));
  const cmd = _[0] || 'help';

  if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
    printUsage();
    return;
  }

  if (cmd === 'init-lab') {
    const dir = path.resolve(_[1] || './sample-workspace');
    const res = await generateVulnerableLab(dir);
    console.log(`Generated vulnerable lab workspace at ${res.targetDir} (${res.filesCreated} files).`);
    return;
  }

  if (cmd === 'scan') {
    const dir = path.resolve(_[1] || './sample-workspace');
    const scan = await scanWorkspace(dir, { domain: flags.domain || 'all' });
    if (flags.json) {
      console.log(JSON.stringify(scan, null, 2));
      return;
    }
    console.log(`\nPermGuard Scan: ${scan.targetDir}`);
    console.log(`Files: ${scan.filesScanned} | Duration: ${scan.durationMs}ms | Score: ${scan.summary.score}/100 (${scan.summary.posture})`);
    console.log(
      `Open Findings: ${scan.summary.open} (Critical: ${scan.summary.bySeverity.critical}, High: ${scan.summary.bySeverity.high}, Medium: ${scan.summary.bySeverity.medium}, Low: ${scan.summary.bySeverity.low})\n`
    );
    for (const f of scan.findings) {
      console.log(`[${f.severity.toUpperCase()}] ${f.ruleId} (${f.id}) — ${f.relativePath}:${f.line}`);
      console.log(`  ${f.title}`);
      console.log(`  Current: ${f.currentState}`);
      console.log(`  Fix:     ${f.targetState}\n`);
    }
    return;
  }

  if (cmd === 'fix') {
    const dir = path.resolve(_[1] || './sample-workspace');
    const scan = await scanWorkspace(dir);
    let targetFindings = scan.findings;
    if (flags.id) {
      targetFindings = targetFindings.filter((f) => f.id === flags.id);
    } else if (!flags.all) {
      console.error('Specify --all or --id <findingId>.');
      process.exitCode = 1;
      return;
    }

    const res = await applyRemediations(dir, targetFindings, { dryRun: Boolean(flags['dry-run']) });
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === 'snapshots') {
    const dir = path.resolve(_[1] || './sample-workspace');
    const snaps = await listSnapshots(dir);
    console.log(JSON.stringify(snaps, null, 2));
    return;
  }

  if (cmd === 'rollback') {
    const snapshotId = _[1];
    const dir = path.resolve(flags.dir || './sample-workspace');
    if (!snapshotId) {
      console.error('Usage: permguard rollback <snapshotId> [--dir <dir>]');
      process.exitCode = 1;
      return;
    }
    const res = await rollbackSnapshot(dir, snapshotId);
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === 'report') {
    const dir = path.resolve(_[1] || './sample-workspace');
    const format = String(flags.format || 'md').toLowerCase();
    const scan = await scanWorkspace(dir);
    const snapshots = await listSnapshots(dir);
    const output =
      format === 'json'
        ? exportAsJson(scan, snapshots)
        : format === 'html'
          ? exportAsHtml(scan, snapshots)
          : exportAsMarkdown(scan, snapshots);
    if (flags.out) {
      await fs.writeFile(path.resolve(flags.out), output, 'utf8');
      console.log(`Report written to ${path.resolve(flags.out)}`);
    } else {
      console.log(output);
    }
    return;
  }

  if (cmd === 'serve') {
    const port = Number(flags.port || 4310);
    // Ensure sample-workspace exists on first start so dashboard works immediately out of the box
    const sampleDir = path.join(PROJECT_ROOT, 'sample-workspace');
    const exists = await fs.stat(sampleDir).catch(() => null);
    if (!exists) {
      await generateVulnerableLab(sampleDir);
    }
    const server = await startServer(port, { defaultTarget: sampleDir });
    const actualPort = server.address()?.port || port;
    console.log(`PermGuard Dashboard running at http://127.0.0.1:${actualPort}`);
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  printUsage();
  process.exitCode = 1;
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
