/**
 * Pure text/JSON/YAML/Dockerfile/Terraform transformation engine.
 * Takes existing file text + a Finding and returns the hardened file text.
 */

const DEFAULT_GITIGNORE_RULES = [
  '.env',
  '.env.*',
  '*.pem',
  '*.key',
  '*.p12',
  '*.pfx',
  '*.jks',
  'id_rsa',
  'id_ed25519',
  'id_ecdsa',
  'id_dsa',
  'credentials.json',
  'secrets.json',
  'secrets.yaml',
  'secrets.yml',
  'secrets.toml',
  'secrets.env',
  'secret.json',
  'secret.yaml',
  'secret.yml',
  'secret.toml',
  'secret.env'
];

const SVC_LEAST_PRIVILEGE_MAP = {
  'iam:*': ['iam:GetRole', 'iam:ListRoles', 'iam:GetPolicy'],
  's3:*': ['s3:GetObject', 's3:ListBucket'],
  'sts:*': ['sts:GetCallerIdentity'],
  'kms:*': ['kms:Decrypt', 'kms:DescribeKey'],
  'ec2:*': ['ec2:DescribeInstances', 'ec2:DescribeSecurityGroups'],
  'secretsmanager:*': ['secretsmanager:GetSecretValue'],
  'lambda:*': ['lambda:InvokeFunction', 'lambda:GetFunction']
};

function transformIamJson(content, fixMeta = {}) {
  let doc;
  try {
    doc = JSON.parse(content);
  } catch {
    return content;
  }

  const statements = Array.isArray(doc.Statement)
    ? doc.Statement
    : doc.Statement
      ? [doc.Statement]
      : [];

  const idx = fixMeta.statementIndex ?? 0;
  const stmt = statements[idx];
  if (!stmt) return content;

  if (fixMeta.issue === 'wildcard_admin') {
    stmt.Action = ['s3:GetObject', 's3:ListBucket', 'ec2:DescribeInstances'];
    if (stmt.Resource === '*' || (Array.isArray(stmt.Resource) && stmt.Resource.includes('*'))) {
      stmt.Resource = 'arn:aws:s3:::app-scoped-bucket/*';
    }
    stmt.Condition = {
      ...(stmt.Condition || {}),
      Bool: {
        ...(stmt.Condition?.Bool || {}),
        'aws:SecureTransport': 'true'
      }
    };
  } else if (fixMeta.issue === 'service_wildcard') {
    const actions = Array.isArray(stmt.Action) ? stmt.Action : [stmt.Action];
    const narrowed = [];
    for (const a of actions) {
      const lower = String(a).toLowerCase();
      if (SVC_LEAST_PRIVILEGE_MAP[lower]) {
        narrowed.push(...SVC_LEAST_PRIVILEGE_MAP[lower]);
      } else {
        narrowed.push(a);
      }
    }
    stmt.Action = [...new Set(narrowed)];
    if (stmt.Resource === '*' || (Array.isArray(stmt.Resource) && stmt.Resource.includes('*'))) {
      stmt.Resource = 'arn:aws:s3:::app-scoped-bucket/*';
    }
  } else if (fixMeta.issue === 'escalation') {
    if (stmt.Resource === '*' || (Array.isArray(stmt.Resource) && stmt.Resource.includes('*'))) {
      stmt.Resource = 'arn:aws:iam::123456789012:role/app-scoped-*';
    }
    stmt.Condition = {
      ...(stmt.Condition || {}),
      Bool: {
        ...(stmt.Condition?.Bool || {}),
        'aws:MultiFactorAuthPresent': 'true'
      }
    };
  } else if (fixMeta.issue === 'wildcard_principal') {
    stmt.Principal = { AWS: 'arn:aws:iam::123456789012:root' };
    stmt.Condition = {
      ...(stmt.Condition || {}),
      StringEquals: {
        ...(stmt.Condition?.StringEquals || {}),
        'aws:PrincipalOrgID': 'o-exampleorgid'
      }
    };
  }

  doc.Statement = Array.isArray(doc.Statement) ? statements : statements[0];
  return JSON.stringify(doc, null, 2) + '\n';
}

function transformGcpIamJson(content, fixMeta = {}) {
  let doc;
  try {
    doc = JSON.parse(content);
  } catch {
    return content;
  }
  if (!Array.isArray(doc.bindings)) return content;
  const binding = doc.bindings[fixMeta.bindingIndex ?? 0];
  if (!binding) return content;

  if (Array.isArray(binding.members)) {
    binding.members = binding.members.map((m) =>
      m === 'allUsers' || m === 'allAuthenticatedUsers'
        ? 'group:security-readers@example.com'
        : m
    );
  }
  if (binding.role === 'roles/owner' || binding.role === 'roles/editor') {
    binding.role = 'roles/viewer';
  }
  return JSON.stringify(doc, null, 2) + '\n';
}

function transformKubernetesYaml(content, strategy) {
  let updated = content;

  if (strategy === 'k8s_rbac_least_privilege') {
    // Replace wildcard verbs, resources, apiGroups while keeping valid YAML
    updated = updated
      .replace(/verbs:\s*\[\s*["']?\*["']?\s*\]/g, 'verbs: ["get", "list"]')
      .replace(/(verbs:\s*\r?\n\s*-\s*)["']?\*["']?/g, '$1"get"\n    - "list"')
      .replace(/resources:\s*\[\s*["']?\*["']?\s*\]/g, 'resources: ["pods", "configmaps"]')
      .replace(/(resources:\s*\r?\n\s*-\s*)["']?\*["']?/g, '$1"pods"\n    - "configmaps"')
      .replace(/apiGroups:\s*\[\s*["']?\*["']?\s*\]/g, 'apiGroups: [""]')
      .replace(/(apiGroups:\s*\r?\n\s*-\s*)["']?\*["']?/g, '$1""');
    return updated;
  }

  if (strategy === 'k8s_scope_secrets') {
    if (!/resourceNames\s*:/i.test(updated)) {
      updated = updated.replace(
        /^([ \t]*)resources:\s*(?:\[\s*["']?(?:secrets|\*)["']?\s*\]|(?:\r?\n\1[ \t]*-\s*[^\r\n]+)+)/gim,
        (match, indent) => {
          if (/secrets|\*/i.test(match)) {
            return `${match}\n${indent}resourceNames: ["app-runtime-secret"]`;
          }
          return match;
        }
      );
    }
    updated = updated.replace(/verbs:\s*\[\s*["']?\*["']?\s*\]/g, 'verbs: ["get"]');
    return updated;
  }

  if (strategy === 'k8s_fix_binding') {
    updated = updated
      .replace(/(name:\s*)cluster-admin\b/g, '$1read-only-role')
      .replace(/(name:\s*)system:unauthenticated\b/g, '$1app-service-account')
      .replace(/(name:\s*)system:authenticated\b/g, '$1app-service-account')
      .replace(/(kind:\s*ServiceAccount\r?\n\s*name:\s*)default\b/g, '$1app-service-account');
    return updated;
  }

  if (strategy === 'k8s_harden_security_context') {
    updated = updated
      .replace(/privileged:\s*true/g, 'privileged: false')
      .replace(/allowPrivilegeEscalation:\s*true/g, 'allowPrivilegeEscalation: false')
      .replace(/hostNetwork:\s*true/g, 'hostNetwork: false')
      .replace(/hostPID:\s*true/g, 'hostPID: false')
      .replace(/^([ \t]*)runAsUser:\s*0\b/gm, '$1runAsUser: 10001\n$1runAsNonRoot: true');
    return updated;
  }

  return updated;
}

function transformDockerfile(content, strategy, fixMeta = {}) {
  const lines = content.split(/\r?\n/);

  if (strategy === 'dockerfile_non_root_user') {
    let replaced = false;
    const out = lines.map((line) => {
      if (/^\s*USER\s+(root|0)(:root|:0)?\s*$/i.test(line)) {
        replaced = true;
        return 'USER 10001';
      }
      return line;
    });
    if (!replaced) {
      // Insert USER 10001 before CMD/ENTRYPOINT or at end
      const cmdIdx = out.findIndex((l) => /^\s*(CMD|ENTRYPOINT)\s+/i.test(l));
      if (cmdIdx >= 0) {
        out.splice(cmdIdx, 0, 'USER 10001');
      } else {
        out.push('USER 10001');
      }
    }
    return out.join('\n').replace(/\n*$/, '\n');
  }

  if (strategy === 'dockerfile_strip_secret') {
    const targetIdx = (fixMeta.line || 1) - 1;
    if (lines[targetIdx] !== undefined) {
      lines[targetIdx] = `# [PermGuard] Removed hardcoded ${fixMeta.varName || 'secret'}; inject via runtime secret`;
    }
    return lines.join('\n');
  }

  return content;
}

function transformDockerCompose(content, fixMeta = {}) {
  let updated = content;
  if (fixMeta.issue === 'privileged') {
    updated = updated.replace(/privileged:\s*true/g, 'privileged: false');
  } else if (fixMeta.issue === 'network_mode') {
    updated = updated.replace(/network_mode:\s*["']?host["']?/g, 'network_mode: bridge');
  } else if (fixMeta.issue === 'cap_add') {
    updated = updated
      .replace(/^\s*-\s*["']?(ALL|SYS_ADMIN|NET_ADMIN)["']?\s*\r?\n?/gim, '')
      .replace(/^[ \t]*cap_add:\s*\r?\n(?=[ \t]*[a-zA-Z_]+:|$)/gim, '')
      .replace(/cap_add:\s*\[[^\]]*\]/gi, 'cap_drop: ["ALL"]');
  } else if (fixMeta.issue === 'docker_sock') {
    updated = updated.replace(
      /^([ \t]*-\s*.*\/var\/run\/docker\.sock.*)$/gm,
      '$1 # [REMOVED-BY-PERMGUARD]'
    );
    // Comment out the line cleanly so YAML remains valid
    updated = updated.replace(
      /^([ \t]*)(-\s*.*\/var\/run\/docker\.sock.*)/gm,
      '$1# [PermGuard removed unsafe socket mount] $2'
    );
  }
  return updated;
}

/**
 * Compute updated file content for text/config-based findings.
 * Returns { transformed: string, changed: boolean }.
 */
export function applyTextTransform(content, finding) {
  const { fixStrategy, fixMeta } = finding;
  let after = content;

  switch (fixStrategy) {
    case 'replace_chmod_777': {
      const lines = content.split(/\r?\n/);
      const idx = (fixMeta.line || 1) - 1;
      if (lines[idx] !== undefined) {
        lines[idx] = lines[idx].replace(
          /\b(chmod\s+(?:-R\s+)?)(0?777|0?666|a\+rwx|ugo\+rwx|o\+w)\b/gi,
          (_, prefix, tok) => `${prefix}${/666/.test(tok) ? '640' : '750'}`
        );
        after = lines.join('\n');
      }
      break;
    }

    case 'update_gitignore': {
      const existingLines = (content || '').split(/\r?\n/).map((l) => l.trim());
      const missing = DEFAULT_GITIGNORE_RULES.filter((rule) => !existingLines.includes(rule));
      if (missing.length > 0) {
        const prefix = content && !content.endsWith('\n') ? content + '\n' : content || '';
        const header = existingLines.some((l) => l.includes('PermGuard'))
          ? ''
          : '# Sensitive credentials & keys (added by PermGuard)\n';
        after = `${prefix}${header}${missing.join('\n')}\n`;
      }
      break;
    }

    case 'iam_json_fix':
      after = transformIamJson(content, fixMeta);
      break;

    case 'gcp_iam_fix':
      after = transformGcpIamJson(content, fixMeta);
      break;

    case 'tf_s3_private_acl':
      after = content.replace(
        /\bacl\s*=\s*"(public-read-write|public-read|authenticated-read)"/g,
        'acl = "private"'
      );
      break;

    case 'tf_restrict_cidr': {
      const lines = content.split(/\r?\n/);
      const idx = (fixMeta.line || 1) - 1;
      if (lines[idx] !== undefined) {
        lines[idx] = lines[idx].replace(
          /cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0\/0"\s*\]/,
          'cidr_blocks = ["10.0.0.0/8"] # Restricted by PermGuard'
        );
        after = lines.join('\n');
      }
      break;
    }

    case 'tf_iam_least_privilege':
      after = content
        .replace(/actions\s*=\s*\[\s*"\*"\s*\]/g, 'actions   = ["s3:GetObject", "s3:ListBucket"]')
        .replace(/resources\s*=\s*\[\s*"\*"\s*\]/g, 'resources = ["arn:aws:s3:::app-scoped-bucket/*"]');
      break;

    case 'k8s_rbac_least_privilege':
    case 'k8s_scope_secrets':
    case 'k8s_fix_binding':
    case 'k8s_harden_security_context':
      after = transformKubernetesYaml(content, fixStrategy);
      break;

    case 'dockerfile_non_root_user':
    case 'dockerfile_strip_secret':
      after = transformDockerfile(content, fixStrategy, fixMeta);
      break;

    case 'compose_harden':
      after = transformDockerCompose(content, fixMeta);
      break;

    case 'strip_git_url_creds':
      after = content.replace(/(url\s*=\s*https?:\/\/)([^:\s@]+:[^@\s]+@)([^\s]+)/gi, '$1$3');
      break;

    case 'redact_npmrc_token':
      after = content.replace(
        /^([^\r\n#]*(?:_authToken|_password|password)\s*=\s*)([^\r\n$][^\r\n]*)$/gim,
        '$1${NPM_TOKEN}'
      );
      break;

    default:
      break;
  }

  return {
    transformed: after,
    changed: after !== content
  };
}
