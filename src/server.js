import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { RULES } from './core/ruleRegistry.js';
import { computeSummary } from './core/models.js';
import { scanWorkspace, scanSnippet } from './scanners/index.js';
import {
  previewFindingFix,
  applyRemediations,
  listSnapshots,
  rollbackSnapshot,
  fixSnippetContent
} from './remediators/remediationManager.js';
import { computeLineDiff } from './remediators/diffUtil.js';
import { generateVulnerableLab } from './demo/labGenerator.js';
import { exportAsHtml, exportAsJson, exportAsMarkdown } from './reports/exporter.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PROJECT_ROOT = path.resolve(__dirname, '..');
const PUBLIC_DIR = path.join(PROJECT_ROOT, 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png'
};

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

async function readJsonBody(req) {
  const chunks = [];
  for await (const chunk of req) {
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  return JSON.parse(raw);
}

export function createAppServer(options = {}) {
  const defaultLabDir = options.defaultTarget || path.join(PROJECT_ROOT, 'sample-workspace');
  const ignoredByTarget = new Map();

  function normalizeTarget(raw) {
    const cleaned = String(raw || '').trim().replace(/^["']|["']$/g, '');
    return path.resolve(cleaned || defaultLabDir);
  }

  function getIgnoredSet(targetDir) {
    const abs = normalizeTarget(targetDir);
    if (!ignoredByTarget.has(abs)) ignoredByTarget.set(abs, new Set());
    return ignoredByTarget.get(abs);
  }

  async function runEnrichedScan(targetDir, domain = 'all') {
    const abs = normalizeTarget(targetDir);
    if (abs === path.resolve(defaultLabDir)) {
      const exists = await fs.stat(abs).catch(() => null);
      if (!exists) {
        await generateVulnerableLab(abs);
      }
    }
    const scan = await scanWorkspace(abs, { domain });
    const ignoredSet = getIgnoredSet(abs);

    for (const f of scan.findings) {
      if (ignoredSet.has(f.id)) f.status = 'ignored';
    }
    scan.summary = computeSummary(scan.findings);
    const snapshots = await listSnapshots(abs);
    return { ...scan, snapshots };
  }

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = urlObj.pathname;

      // API Routes
      if (pathname === '/api/health' && req.method === 'GET') {
        return sendJson(res, 200, {
          ok: true,
          platform: process.platform,
          nodeVersion: process.version,
          projectRoot: PROJECT_ROOT,
          defaultTarget: defaultLabDir
        });
      }

      if (pathname === '/api/rules' && req.method === 'GET') {
        return sendJson(res, 200, { rules: RULES });
      }

      if (pathname === '/api/scan' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const target = body.targetDir || defaultLabDir;
        const domain = body.domain || 'all';
        const result = await runEnrichedScan(target, domain);
        return sendJson(res, 200, result);
      }

      if (pathname === '/api/lab/init' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const target = normalizeTarget(body.targetDir);
        ignoredByTarget.delete(target);
        const labInfo = await generateVulnerableLab(target);
        const scan = await runEnrichedScan(target, 'all');
        return sendJson(res, 200, { labInfo, scan });
      }

      if (pathname === '/api/upload-scan' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const incomingFiles = Array.isArray(body.files) ? body.files : [];
        if (incomingFiles.length === 0) {
          return sendJson(res, 400, { error: 'Please select at least one file to upload and scan.' });
        }

        const batchId = `upload-${new Date().toISOString().replace(/[:.]/g, '-')}-${crypto.randomBytes(2).toString('hex')}`;
        const uploadRoot = path.join(PROJECT_ROOT, 'uploaded-workspaces', batchId);
        await fs.mkdir(uploadRoot, { recursive: true });

        let filesUploaded = 0;
        for (const item of incomingFiles) {
          if (!item || typeof item.relativePath !== 'string') continue;
          const cleanRel = item.relativePath
            .replace(/\\/g, '/')
            .replace(/^\/+/, '')
            .split('/')
            .filter((seg) => seg && seg !== '.' && seg !== '..')
            .join('/');
          if (!cleanRel) continue;

          const destPath = path.resolve(uploadRoot, cleanRel);
          if (!destPath.startsWith(uploadRoot + path.sep) && destPath !== uploadRoot) continue;

          await fs.mkdir(path.dirname(destPath), { recursive: true });
          await fs.writeFile(destPath, String(item.content ?? ''), 'utf8');
          filesUploaded += 1;
        }

        if (filesUploaded === 0) {
          return sendJson(res, 400, { error: 'No valid file paths were provided.' });
        }

        const scan = await runEnrichedScan(uploadRoot, 'all');
        return sendJson(res, 200, { uploadDir: uploadRoot, filesUploaded, scan });
      }

      if (pathname === '/api/download-file' && req.method === 'GET') {
        const target = normalizeTarget(urlObj.searchParams.get('targetDir'));
        const rel = String(urlObj.searchParams.get('relativePath') || '').replace(/^\/+/, '');
        const resolved = path.resolve(target, rel);
        if (!resolved.startsWith(target + path.sep) && resolved !== target) {
          return sendJson(res, 403, { error: 'Invalid file path' });
        }
        const content = await fs.readFile(resolved, 'utf8').catch(() => null);
        if (content === null) {
          return sendJson(res, 404, { error: 'File not found' });
        }
        const downloadName = path.basename(resolved).replace(/["\r\n]/g, '_');
        res.writeHead(200, {
          'Content-Type': 'text/plain; charset=utf-8',
          'Content-Disposition': `attachment; filename="${downloadName}"`
        });
        return res.end(content);
      }

      if (pathname === '/api/preview' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const target = body.targetDir || defaultLabDir;
        const scan = await runEnrichedScan(target, 'all');
        const finding = scan.findings.find((f) => f.id === body.findingId);
        if (!finding) return sendJson(res, 404, { error: 'Finding not found' });
        const preview = await previewFindingFix(finding);
        return sendJson(res, 200, { finding, preview });
      }

      if (pathname === '/api/fix' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const target = body.targetDir || defaultLabDir;
        const scanBefore = await runEnrichedScan(target, 'all');
        let selected = scanBefore.findings.filter((f) => f.status === 'open');
        if (!body.fixAll && Array.isArray(body.findingIds)) {
          const idSet = new Set(body.findingIds);
          selected = selected.filter((f) => idSet.has(f.id));
        }
        const remediation = await applyRemediations(target, selected, {
          dryRun: Boolean(body.dryRun)
        });
        const scanAfter = await runEnrichedScan(target, 'all');
        return sendJson(res, 200, { remediation, scan: scanAfter });
      }

      if (pathname === '/api/ignore' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const target = body.targetDir || defaultLabDir;
        const ignoredSet = getIgnoredSet(target);
        if (body.ignored) ignoredSet.add(body.findingId);
        else ignoredSet.delete(body.findingId);
        const scan = await runEnrichedScan(target, 'all');
        return sendJson(res, 200, { scan });
      }

      if (pathname === '/api/snapshots' && req.method === 'GET') {
        const target = urlObj.searchParams.get('targetDir') || defaultLabDir;
        const snapshots = await listSnapshots(target);
        return sendJson(res, 200, { snapshots });
      }

      if (pathname === '/api/rollback' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const target = body.targetDir || defaultLabDir;
        if (!body.snapshotId) return sendJson(res, 400, { error: 'snapshotId is required' });
        const rollback = await rollbackSnapshot(target, body.snapshotId);
        const scan = await runEnrichedScan(target, 'all');
        return sendJson(res, 200, { rollback, scan });
      }

      if (pathname === '/api/analyze-snippet' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const type = body.type || 'iam_json';
        const content = String(body.content || '');
        const findings = scanSnippet(type, content);
        const fixedContent = fixSnippetContent(content, findings);
        const diff = computeLineDiff(content, fixedContent);
        return sendJson(res, 200, {
          type,
          findings,
          summary: computeSummary(findings),
          fixedContent,
          diff
        });
      }

      if (pathname === '/api/export' && req.method === 'GET') {
        const target = urlObj.searchParams.get('targetDir') || defaultLabDir;
        const format = (urlObj.searchParams.get('format') || 'md').toLowerCase();
        const scan = await runEnrichedScan(target, 'all');
        const snapshots = scan.snapshots || [];

        if (format === 'json') {
          res.writeHead(200, {
            'Content-Type': 'application/json; charset=utf-8',
            'Content-Disposition': 'attachment; filename="permguard-report.json"'
          });
          return res.end(exportAsJson(scan, snapshots));
        }
        if (format === 'html') {
          res.writeHead(200, {
            'Content-Type': 'text/html; charset=utf-8',
            'Content-Disposition': 'attachment; filename="permguard-report.html"'
          });
          return res.end(exportAsHtml(scan, snapshots));
        }
        res.writeHead(200, {
          'Content-Type': 'text/markdown; charset=utf-8',
          'Content-Disposition': 'attachment; filename="permguard-report.md"'
        });
        return res.end(exportAsMarkdown(scan, snapshots));
      }

      // Static Dashboard Serving
      const relAsset = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
      const safePath = path.normalize(path.join(PUBLIC_DIR, relAsset));
      if (!safePath.startsWith(PUBLIC_DIR)) {
        res.writeHead(403);
        return res.end('Forbidden');
      }

      const data = await fs.readFile(safePath).catch(() => null);
      if (!data) {
        res.writeHead(404);
        return res.end('Not found');
      }

      const ext = path.extname(safePath).toLowerCase();
      res.writeHead(200, {
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
        'Cache-Control': 'no-store'
      });
      res.end(data);
    } catch (err) {
      sendJson(res, 500, { error: err.message || 'Internal server error' });
    }
  });

  return server;
}

export function startServer(port = 4310, options = {}) {
  const server = createAppServer(options);
  const maxAttempts = 20;

  return new Promise((resolve, reject) => {
    let currentPort = port === undefined || port === null ? 4310 : Number(port);
    let attempts = 0;

    const tryListen = () => {
      server.once('error', onError);
      server.listen(currentPort, '127.0.0.1', () => {
        server.removeListener('error', onError);
        resolve(server);
      });
    };

    const onError = (err) => {
      if (err.code === 'EADDRINUSE' && attempts < maxAttempts) {
        attempts += 1;
        const busyPort = currentPort;
        currentPort += 1;
        console.warn(`Port ${busyPort} is already in use; trying port ${currentPort}...`);
        tryListen();
      } else {
        reject(err);
      }
    };

    tryListen();
  });
}
