import fs from 'node:fs/promises';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

/**
 * Generate a realistic, isolated vulnerable lab workspace to demonstrate
 * Permission Misconfiguration Identification & Auto-Correction.
 */
export async function generateVulnerableLab(targetDir) {
  const absDir = path.resolve(targetDir);

  // Clear old backup snapshots if regenerating
  await fs.rm(path.join(absDir, '.permguard-backups'), { recursive: true, force: true }).catch(() => {});

  const files = {
    'secrets/.env': [
      'APP_ENV=production',
      'DATABASE_URL=postgres://app:demo_placeholder_password@db.internal:5432/prod',
      'JWT_SIGNING_SECRET=demo_only_not_a_real_secret_token_value'
    ].join('\n') + '\n',

    'secrets/deploy_key.pem': [
      '-----BEGIN DEMO PRIVATE KEY-----',
      'DEMO-LAB-PLACEHOLDER-KEY-MATERIAL-NOT-REAL',
      '-----END DEMO PRIVATE KEY-----'
    ].join('\n') + '\n',

    'aws/admin-policy.json': JSON.stringify(
      {
        Version: '2012-10-17',
        Statement: [
          {
            Sid: 'AllowFullAdminWildcard',
            Effect: 'Allow',
            Action: '*',
            Resource: '*'
          },
          {
            Sid: 'AllowServiceWildcard',
            Effect: 'Allow',
            Action: ['s3:*', 'iam:PassRole'],
            Resource: '*'
          }
        ]
      },
      null,
      2
    ) + '\n',

    'aws/s3-public-policy.json': JSON.stringify(
      {
        Version: '2012-10-17',
        Statement: [
          {
            Sid: 'PublicReadBucket',
            Effect: 'Allow',
            Principal: '*',
            Action: ['s3:GetObject'],
            Resource: 'arn:aws:s3:::corp-customer-exports/*'
          }
        ]
      },
      null,
      2
    ) + '\n',

    'gcp/iam-policy.json': JSON.stringify(
      {
        bindings: [
          {
            role: 'roles/owner',
            members: ['allUsers', 'user:dev-lead@example.com']
          }
        ]
      },
      null,
      2
    ) + '\n',

    'terraform/main.tf': `resource "aws_s3_bucket_acl" "data_lake" {
  bucket = "corp-data-lake"
  acl    = "public-read-write"
}

resource "aws_security_group_rule" "ssh_anywhere" {
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
}

data "aws_iam_policy_document" "overbroad" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}
`,

    'k8s/rbac-and-pod.yaml': `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: overly-permissive-role
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: unsafe-admin-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
  - kind: Group
    name: system:authenticated
    apiGroup: rbac.authorization.k8s.io
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: insecure-api
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: api
          image: node:20-alpine
          securityContext:
            privileged: true
            allowPrivilegeEscalation: true
            runAsUser: 0
`,

    Dockerfile: `FROM node:20-alpine
WORKDIR /app
COPY . .
ENV DB_MASTER_PASSWORD=demo_hardcoded_password_123
RUN chmod 777 /app
USER root
CMD ["node", "server.js"]
`,

    'docker-compose.yml': `services:
  backend:
    build: .
    privileged: true
    network_mode: host
    cap_add:
      - SYS_ADMIN
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
`,

    '.npmrc': `registry=https://registry.npmjs.org/
//registry.npmjs.org/:_authToken=npm_demo_insecure_token_987654
`,

    'scripts/setup.sh': `#!/usr/bin/env bash
mkdir -p /var/app/uploads
chmod -R 777 /var/app/uploads
chmod 666 ./secrets/deploy_key.pem
`
  };

  for (const [relPath, content] of Object.entries(files)) {
    const fullPath = path.join(absDir, relPath);
    await fs.mkdir(path.dirname(fullPath), { recursive: true });
    await fs.writeFile(fullPath, content, 'utf8');
  }

  // Remove .gitignore if present so FS-003 triggers cleanly
  await fs.rm(path.join(absDir, '.gitignore'), { force: true }).catch(() => {});

  // Explicitly seed overly-broad OS permissions on the secrets folder & files
  // so OS built-in tools (icacls on Windows / chmod on Unix) detect & fix real ACLs.
  const secretsDir = path.join(absDir, 'secrets');
  const envFile = path.join(absDir, 'secrets', '.env');
  const keyFile = path.join(absDir, 'secrets', 'deploy_key.pem');

  if (process.platform === 'win32') {
    await execFileAsync('icacls', [secretsDir, '/grant', 'Everyone:(OI)(CI)(M)'], { timeout: 5000 }).catch(() => {});
    await execFileAsync('icacls', [envFile, '/grant', 'Everyone:(F)'], { timeout: 5000 }).catch(() => {});
    await execFileAsync('icacls', [keyFile, '/grant', 'Users:(R)'], { timeout: 5000 }).catch(() => {});
  } else {
    await fs.chmod(secretsDir, 0o777).catch(() => {});
    await fs.chmod(envFile, 0o644).catch(() => {});
    await fs.chmod(keyFile, 0o644).catch(() => {});
  }

  return {
    targetDir: absDir,
    filesCreated: Object.keys(files).length
  };
}
