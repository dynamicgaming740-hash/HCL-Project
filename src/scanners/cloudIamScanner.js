import fs from 'node:fs/promises';
import { createFinding, DOMAIN, SEVERITY } from '../core/models.js';
import { findLineNumber } from '../core/fileWalker.js';

const SENSITIVE_SVC_WILDCARDS = ['iam:*', 's3:*', 'sts:*', 'kms:*', 'ec2:*', 'secretsmanager:*', 'lambda:*'];
const ESCALATION_ACTIONS = new Set([
  'iam:passrole',
  'iam:createpolicyversion',
  'iam:setdefaultpolicyversion',
  'iam:attachuserpolicy',
  'iam:attachrolepolicy',
  'iam:attachgrouppolicy',
  'iam:putuserpolicy',
  'iam:putrolepolicy',
  'sts:assumerole'
]);

function asArray(val) {
  if (val === undefined || val === null) return [];
  return Array.isArray(val) ? val : [val];
}

function isWildcardPrincipal(principal) {
  if (!principal) return false;
  if (principal === '*') return true;
  if (typeof principal === 'object') {
    for (const v of Object.values(principal)) {
      if (asArray(v).some((item) => item === '*')) return true;
    }
  }
  return false;
}

export function scanIamJsonContent(content, filePath, relativePath) {
  const findings = [];
  let doc;
  try {
    doc = JSON.parse(content);
  } catch {
    return findings;
  }

  if (!doc || typeof doc !== 'object') return findings;

  // AWS IAM Policy Document
  const statements = asArray(doc.Statement || doc.statement);
  if (statements.length > 0) {
    statements.forEach((stmt, idx) => {
      if (!stmt || typeof stmt !== 'object') return;
      const effect = String(stmt.Effect || '').toLowerCase();
      if (effect !== 'allow') return;

      const sid = stmt.Sid || `Statement[${idx}]`;
      const actions = asArray(stmt.Action).map(String);
      const resources = asArray(stmt.Resource).map(String);
      const hasWildcardAction = actions.includes('*') || actions.includes('*:*');
      const hasWildcardResource = resources.includes('*');

      const searchAnchor = stmt.Sid ? `"${stmt.Sid}"` : `"Action"`;
      const line = findLineNumber(content, searchAnchor);

      // IAM-001: Action * & Resource *
      if (hasWildcardAction && hasWildcardResource) {
        findings.push(
          createFinding({
            ruleId: 'IAM-001',
            title: `Full Admin Wildcard (*:*) in IAM Statement "${sid}"`,
            domain: DOMAIN.CLOUD_IAM,
            severity: SEVERITY.CRITICAL,
            filePath,
            relativePath,
            line,
            locator: `iam-stmt-${idx}-admin`,
            description: `IAM statement "${sid}" grants Allow Action: "*" on Resource: "*", enabling complete account takeover.`,
            recommendation: 'Scope Action to specific least-privilege operations and narrow Resource to specific ARNs.',
            currentState: `Effect: Allow, Action: ${JSON.stringify(stmt.Action)}, Resource: ${JSON.stringify(stmt.Resource)}`,
            targetState: 'Scoped read/describe actions with explicit ARN or Condition constraints',
            cwe: 'CWE-269',
            cis: 'CIS-AWS-1.16',
            autoFixable: true,
            fixStrategy: 'iam_json_fix',
            fixMeta: { statementIndex: idx, issue: 'wildcard_admin' }
          })
        );
      } else {
        // IAM-002: Service wildcard on *
        const svcWildcards = actions.filter((a) => SENSITIVE_SVC_WILDCARDS.includes(a.toLowerCase()));
        if (svcWildcards.length > 0 && hasWildcardResource) {
          findings.push(
            createFinding({
              ruleId: 'IAM-002',
              title: `Service Wildcard (${svcWildcards.join(', ')}) on Resource "*"`,
              domain: DOMAIN.CLOUD_IAM,
              severity: SEVERITY.HIGH,
              filePath,
              relativePath,
              line,
              locator: `iam-stmt-${idx}-svc-wildcard`,
              description: `Statement "${sid}" allows "${svcWildcards.join(', ')}" on all resources ("*").`,
              recommendation: 'Replace service:* with specific required actions (e.g., Get*, List*, Describe*).',
              currentState: `Action: ${JSON.stringify(stmt.Action)}, Resource: "*"`,
              targetState: 'Explicit least-privilege service actions',
              cwe: 'CWE-250',
              cis: 'CIS-AWS-1.22',
              autoFixable: true,
              fixStrategy: 'iam_json_fix',
              fixMeta: { statementIndex: idx, issue: 'service_wildcard', svcWildcards }
            })
          );
        }

        // IAM-004: Privilege escalation actions on *
        const escHits = actions.filter((a) => ESCALATION_ACTIONS.has(a.toLowerCase()));
        if (escHits.length > 0 && hasWildcardResource) {
          findings.push(
            createFinding({
              ruleId: 'IAM-004',
              title: `Privilege Escalation Action (${escHits.join(', ')}) on "*"`,
              domain: DOMAIN.CLOUD_IAM,
              severity: SEVERITY.HIGH,
              filePath,
              relativePath,
              line,
              locator: `iam-stmt-${idx}-escalation`,
              description: `Statement "${sid}" allows privilege escalation action(s) [${escHits.join(', ')}] on any resource ("*").`,
              recommendation: 'Scope Resource to explicit role/policy ARNs and enforce aws:MultiFactorAuthPresent condition.',
              currentState: `Action: ${JSON.stringify(escHits)}, Resource: "*"`,
              targetState: 'Scoped ARN prefix + MFA Condition',
              cwe: 'CWE-269',
              cis: 'CIS-AWS-1.15',
              autoFixable: true,
              fixStrategy: 'iam_json_fix',
              fixMeta: { statementIndex: idx, issue: 'escalation' }
            })
          );
        }
      }

      // IAM-003: Principal: "*" without Condition
      if (isWildcardPrincipal(stmt.Principal) && (!stmt.Condition || Object.keys(stmt.Condition).length === 0)) {
        findings.push(
          createFinding({
            ruleId: 'IAM-003',
            title: `Public Wildcard Principal ("*") Without Condition in "${sid}"`,
            domain: DOMAIN.CLOUD_IAM,
            severity: SEVERITY.CRITICAL,
            filePath,
            relativePath,
            line: findLineNumber(content, '"Principal"'),
            locator: `iam-stmt-${idx}-principal`,
            description: `Resource/trust policy "${sid}" sets Principal to "*" with no Condition, granting anonymous/public access.`,
            recommendation: 'Restrict Principal to trusted AWS account/role ARNs or enforce aws:SourceAccount condition.',
            currentState: `Principal: ${JSON.stringify(stmt.Principal)}, Condition: none`,
            targetState: 'Principal scoped to account ARN + aws:PrincipalOrgID condition',
            cwe: 'CWE-284',
            cis: 'CIS-AWS-2.1.5',
            autoFixable: true,
            fixStrategy: 'iam_json_fix',
            fixMeta: { statementIndex: idx, issue: 'wildcard_principal' }
          })
        );
      }
    });
  }

  // GCP IAM Bindings JSON (`bindings: [{ role: "roles/owner", members: ["allUsers"] }]`)
  if (Array.isArray(doc.bindings)) {
    doc.bindings.forEach((binding, idx) => {
      if (!binding || typeof binding !== 'object') return;
      const members = asArray(binding.members).map(String);
      const role = String(binding.role || '');
      const isPublic = members.some((m) => m === 'allUsers' || m === 'allAuthenticatedUsers');
      const isPrimitiveAdmin = role === 'roles/owner' || role === 'roles/editor';
      if (isPublic || isPrimitiveAdmin) {
        findings.push(
          createFinding({
            ruleId: isPublic ? 'IAM-003' : 'IAM-001',
            title: isPublic
              ? `GCP IAM Binding Exposes "${role}" to ${members.filter((m) => m.startsWith('all')).join(', ')}`
              : `GCP IAM Uses Over-Privileged Primitive Role "${role}"`,
            domain: DOMAIN.CLOUD_IAM,
            severity: SEVERITY.CRITICAL,
            filePath,
            relativePath,
            line: findLineNumber(content, role || 'bindings'),
            locator: `gcp-binding-${idx}`,
            description: `GCP IAM binding grants "${role}" to [${members.join(', ')}].`,
            recommendation: 'Replace allUsers/allAuthenticatedUsers with specific principals and use predefined least-privilege roles.',
            currentState: `role: ${role}, members: ${JSON.stringify(members)}`,
            targetState: 'Scoped member + least-privilege viewer/custom role',
            cwe: 'CWE-284',
            cis: 'CIS-GCP-1.1',
            autoFixable: true,
            fixStrategy: 'gcp_iam_fix',
            fixMeta: { bindingIndex: idx }
          })
        );
      }
    });
  }

  return findings;
}

export function scanTerraformContent(content, filePath, relativePath) {
  const findings = [];

  // TF-001: Public S3 ACL
  const aclRegex = /\bacl\s*=\s*"(public-read-write|public-read|authenticated-read)"/g;
  let match;
  while ((match = aclRegex.exec(content)) !== null) {
    const line = findLineNumber(content, match[0], match.index);
    findings.push(
      createFinding({
        ruleId: 'TF-001',
        title: `Terraform Public S3 ACL ("${match[1]}")`,
        domain: DOMAIN.CLOUD_IAM,
        severity: SEVERITY.CRITICAL,
        filePath,
        relativePath,
        line,
        locator: `tf-acl-${line}`,
        description: `Terraform configures bucket ACL "${match[1]}", exposing storage objects publicly.`,
        recommendation: 'Set acl = "private" and attach an aws_s3_bucket_public_access_block resource.',
        currentState: match[0],
        targetState: 'acl = "private"',
        cwe: 'CWE-732',
        cis: 'CIS-AWS-2.1.5',
        autoFixable: true,
        fixStrategy: 'tf_s3_private_acl',
        fixMeta: { line, original: match[0] }
      })
    );
  }

  // TF-002: 0.0.0.0/0 open ingress
  const cidrRegex = /cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0\/0"\s*\]/g;
  while ((match = cidrRegex.exec(content)) !== null) {
    const line = findLineNumber(content, match[0], match.index);
    // Check nearby lines for sensitive ports or all traffic
    const windowStart = Math.max(0, match.index - 220);
    const windowText = content.slice(windowStart, match.index + 120);
    const isSensitivePort = /(from_port\s*=\s*(0|22|3389|3306|5432|6379|27017)|protocol\s*=\s*"-1")/i.test(
      windowText
    );
    if (isSensitivePort) {
      findings.push(
        createFinding({
          ruleId: 'TF-002',
          title: 'Terraform Security Group Ingress Open to 0.0.0.0/0',
          domain: DOMAIN.CLOUD_IAM,
          severity: SEVERITY.HIGH,
          filePath,
          relativePath,
          line,
          locator: `tf-cidr-${line}`,
          description: `Security group ingress rule at line ${line} opens sensitive or all ports to 0.0.0.0/0 (entire internet).`,
          recommendation: 'Restrict cidr_blocks to internal VPC/VPN CIDR (e.g., ["10.0.0.0/8"]).',
          currentState: match[0],
          targetState: 'cidr_blocks = ["10.0.0.0/8"]',
          cwe: 'CWE-284',
          cis: 'CIS-AWS-5.2',
          autoFixable: true,
          fixStrategy: 'tf_restrict_cidr',
          fixMeta: { line, original: match[0] }
        })
      );
    }
  }

  // Inline IAM policy strings inside Terraform (actions = ["*"], resources = ["*"])
  const tfWildcardAction = /actions\s*=\s*\[\s*"\*"\s*\][\s\S]{0,120}?resources\s*=\s*\[\s*"\*"\s*\]/g;
  while ((match = tfWildcardAction.exec(content)) !== null) {
    const line = findLineNumber(content, match[0], match.index);
    findings.push(
      createFinding({
        ruleId: 'IAM-001',
        title: 'Terraform IAM Policy Document Grants Wildcard Actions (*)',
        domain: DOMAIN.CLOUD_IAM,
        severity: SEVERITY.CRITICAL,
        filePath,
        relativePath,
        line,
        locator: `tf-iam-${line}`,
        description: `Terraform IAM policy block at line ${line} allows actions = ["*"] on resources = ["*"].`,
        recommendation: 'Enumerate specific IAM actions instead of ["*"].',
        currentState: 'actions = ["*"] / resources = ["*"]',
        targetState: 'actions = ["s3:GetObject", "s3:ListBucket"]',
        cwe: 'CWE-269',
        cis: 'CIS-AWS-1.16',
        autoFixable: true,
        fixStrategy: 'tf_iam_least_privilege',
        fixMeta: { line }
      })
    );
  }

  return findings;
}

export async function scanCloudIam(files) {
  const findings = [];

  for (const file of files) {
    if (file.ext === '.json') {
      if (file.name === 'package.json' || file.name === 'package-lock.json' || file.name === 'tsconfig.json') {
        continue;
      }
      try {
        const content = await fs.readFile(file.filePath, 'utf8');
        findings.push(...scanIamJsonContent(content, file.filePath, file.relativePath));
      } catch {
        // ignore unreadable
      }
    } else if (file.ext === '.tf') {
      try {
        const content = await fs.readFile(file.filePath, 'utf8');
        findings.push(...scanTerraformContent(content, file.filePath, file.relativePath));
      } catch {
        // ignore unreadable
      }
    }
  }

  return findings;
}
