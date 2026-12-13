import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import {
  scanWorkspace,
  scanSnippet,
  previewFindingFix,
  applyRemediations,
  listSnapshots,
  rollbackSnapshot,
  fixSnippetContent,
  generateVulnerableLab
} from '../src/index.js';
import { createAppServer } from '../src/server.js';

async function makeTempDir() {
  return fs.mkdtemp(path.join(os.tmpdir(), 'permguard-test-'));
}

/**
 * Dispatch an HTTP request directly to the Node http.Server request listener
 * so API & static route tests run reliably without requiring socket/port binding.
 */
function dispatchHttp(server, method, urlPath, bodyObj = null) {
  return new Promise((resolve, reject) => {
    const payload = bodyObj ? JSON.stringify(bodyObj) : '';
    const req = Readable.from(payload ? [Buffer.from(payload)] : []);
    req.method = method;
    req.url = urlPath;
    req.headers = {
      host: '127.0.0.1:4310',
      'content-type': 'application/json'
    };

    const chunks = [];
    let statusCode = 200;
    let headers = {};

    const res = {
      writeHead(code, hdrs = {}) {
        statusCode = code;
        headers = { ...headers, ...hdrs };
      },
      setHeader(k, v) {
        headers[k.toLowerCase()] = v;
      },
      write(chunk) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
      },
      end(chunk) {
        if (chunk) {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
        }
        const text = Buffer.concat(chunks).toString('utf8');
        resolve({
          status: statusCode,
          headers,
          text,
          json() {
            return JSON.parse(text);
          }
        });
      }
    };

    try {
      server.emit('request', req, res);
    } catch (err) {
      reject(err);
    }
  });
}

test('generates vulnerable lab, identifies multi-domain misconfigurations, fixes all, and rolls back cleanly', async () => {
  const dir = await makeTempDir();
  try {
    const lab = await generateVulnerableLab(dir);
    assert.ok(lab.filesCreated >= 10);

    const initialScan = await scanWorkspace(dir);
    assert.ok(initialScan.findings.length >= 12, `Expected >=12 findings, got ${initialScan.findings.length}`);
    assert.ok(initialScan.summary.score < 40, `Expected low initial score, got ${initialScan.summary.score}`);

    // Verify all 4 domains are detected
    assert.ok(initialScan.summary.byDomain.filesystem > 0, 'Expected filesystem findings');
    assert.ok(initialScan.summary.byDomain.cloud_iam > 0, 'Expected cloud_iam findings');
    assert.ok(initialScan.summary.byDomain.kubernetes > 0, 'Expected kubernetes findings');
    assert.ok(initialScan.summary.byDomain.container_git > 0, 'Expected container_git findings');

    // Preview diff for an IAM finding
    const iamFinding = initialScan.findings.find((f) => f.ruleId === 'IAM-001');
    assert.ok(iamFinding);
    const preview = await previewFindingFix(iamFinding);
    assert.equal(preview.canPreview, true);
    assert.equal(preview.changed, true);
    assert.ok(preview.diff.some((d) => d.type === 'remove'));
    assert.ok(preview.diff.some((d) => d.type === 'add'));

    // Dry-run should not mutate files
    const dryRunRes = await applyRemediations(dir, initialScan.findings, { dryRun: true });
    assert.equal(dryRunRes.dryRun, true);
    assert.equal(dryRunRes.snapshotId, null);

    // Apply all remediations
    const fixRes = await applyRemediations(dir, initialScan.findings);
    assert.ok(fixRes.snapshotId, 'Expected snapshotId to be created');
    assert.ok(fixRes.appliedCount >= 10, `Expected >=10 fixes applied, got ${fixRes.appliedCount}`);

    // Re-scan after remediation — score must dramatically improve and open findings must drop
    const postFixScan = await scanWorkspace(dir);
    assert.ok(
      postFixScan.summary.score >= 85,
      `Expected hardened score >=85 after auto-fix, got ${postFixScan.summary.score} (remaining: ${postFixScan.findings.map((f) => f.ruleId).join(', ')})`
    );
    assert.ok(postFixScan.summary.open < initialScan.summary.open);

    // Rollback snapshot and verify original misconfigurations return
    const snaps = await listSnapshots(dir);
    assert.equal(snaps.length, 1);
    const rb = await rollbackSnapshot(dir, fixRes.snapshotId);
    assert.ok(rb.restored.length > 0);

    const postRollbackScan = await scanWorkspace(dir);
    assert.equal(postRollbackScan.summary.open, initialScan.summary.open);
    assert.equal(postRollbackScan.summary.score, initialScan.summary.score);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('snippet analyzer detects and auto-corrects IAM, Terraform, K8s, and Dockerfile snippets', () => {
  const iamRaw = JSON.stringify({
    Version: '2012-10-17',
    Statement: [{ Sid: 'Admin', Effect: 'Allow', Action: '*', Resource: '*' }]
  });
  const iamFindings = scanSnippet('iam_json', iamRaw);
  assert.equal(iamFindings.length, 1);
  assert.equal(iamFindings[0].ruleId, 'IAM-001');
  const iamFixed = fixSnippetContent(iamRaw, iamFindings);
  assert.equal(scanSnippet('iam_json', iamFixed).length, 0);

  const tfRaw = `resource "aws_s3_bucket_acl" "b" {\n  acl = "public-read"\n}\n`;
  const tfFindings = scanSnippet('terraform', tfRaw);
  assert.equal(tfFindings.length, 1);
  const tfFixed = fixSnippetContent(tfRaw, tfFindings);
  assert.match(tfFixed, /acl = "private"/);
  assert.equal(scanSnippet('terraform', tfFixed).length, 0);

  const dfRaw = `FROM node:20-alpine\nUSER root\nCMD ["node", "app.js"]\n`;
  const dfFindings = scanSnippet('dockerfile', dfRaw);
  assert.equal(dfFindings.length, 1);
  const dfFixed = fixSnippetContent(dfRaw, dfFindings);
  assert.match(dfFixed, /USER 10001/);
  assert.equal(scanSnippet('dockerfile', dfFixed).length, 0);
});

test('REST API endpoints and static dashboard operate end-to-end', async () => {
  const dir = await makeTempDir();
  const server = createAppServer({ defaultTarget: dir });

  try {
    const healthRes = await dispatchHttp(server, 'GET', '/api/health');
    assert.equal(healthRes.status, 200);
    assert.equal(healthRes.json().ok, true);

    const rulesRes = await dispatchHttp(server, 'GET', '/api/rules');
    assert.equal(rulesRes.status, 200);
    assert.ok(rulesRes.json().rules.length >= 15);

    const initRes = await dispatchHttp(server, 'POST', '/api/lab/init', { targetDir: dir });
    assert.equal(initRes.status, 200);
    const initData = initRes.json();
    assert.ok(initData.scan.findings.length >= 10);

    const firstId = initData.scan.findings[0].id;
    const previewRes = await dispatchHttp(server, 'POST', '/api/preview', {
      targetDir: dir,
      findingId: firstId
    });
    assert.equal(previewRes.status, 200);
    assert.equal(previewRes.json().preview.canPreview, true);

    const ignoreRes = await dispatchHttp(server, 'POST', '/api/ignore', {
      targetDir: dir,
      findingId: firstId,
      ignored: true
    });
    assert.equal(ignoreRes.status, 200);
    assert.equal(ignoreRes.json().scan.summary.ignored, 1);

    await dispatchHttp(server, 'POST', '/api/ignore', {
      targetDir: dir,
      findingId: firstId,
      ignored: false
    });

    const fixRes = await dispatchHttp(server, 'POST', '/api/fix', {
      targetDir: dir,
      fixAll: true
    });
    assert.equal(fixRes.status, 200);
    const fixData = fixRes.json();
    assert.ok(fixData.scan.summary.score >= 85);
    assert.ok(fixData.remediation.snapshotId);

    const mdRes = await dispatchHttp(
      server,
      'GET',
      `/api/export?targetDir=${encodeURIComponent(dir)}&format=md`
    );
    assert.equal(mdRes.status, 200);
    assert.match(mdRes.text, /PermGuard/);

    const snippetRes = await dispatchHttp(server, 'POST', '/api/analyze-snippet', {
      type: 'dockerfile',
      content: 'FROM node:20-alpine\nUSER root\n'
    });
    assert.equal(snippetRes.status, 200);
    assert.match(snippetRes.json().fixedContent, /USER 10001/);

    const rbRes = await dispatchHttp(server, 'POST', '/api/rollback', {
      targetDir: dir,
      snapshotId: fixData.remediation.snapshotId
    });
    assert.equal(rbRes.status, 200);
    assert.ok(rbRes.json().scan.summary.score < 40);

    const htmlRes = await dispatchHttp(server, 'GET', '/');
    assert.equal(htmlRes.status, 200);
    assert.match(htmlRes.text, /PermGuard/);

    // Upload files & scan + fix + download
    const uploadRes = await dispatchHttp(server, 'POST', '/api/upload-scan', {
      files: [
        {
          relativePath: 'aws/policy.json',
          content: JSON.stringify({
            Version: '2012-10-17',
            Statement: [{ Sid: 'Wildcard', Effect: 'Allow', Action: '*', Resource: '*' }]
          })
        }
      ]
    });
    assert.equal(uploadRes.status, 200);
    const uploadData = uploadRes.json();
    assert.equal(uploadData.filesUploaded, 1);
    assert.equal(uploadData.scan.findings.length, 1);

    try {
      const fixUploadRes = await dispatchHttp(server, 'POST', '/api/fix', {
        targetDir: uploadData.uploadDir,
        fixAll: true
      });
      assert.equal(fixUploadRes.status, 200);
      assert.equal(fixUploadRes.json().scan.summary.open, 0);

      const dlRes = await dispatchHttp(
        server,
        'GET',
        `/api/download-file?targetDir=${encodeURIComponent(uploadData.uploadDir)}&relativePath=aws/policy.json`
      );
      assert.equal(dlRes.status, 200);
      assert.match(dlRes.text, /aws:SecureTransport/);
    } finally {
      await fs.rm(uploadData.uploadDir, { recursive: true, force: true });
    }
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});
