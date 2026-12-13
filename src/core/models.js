import crypto from 'node:crypto';

export const SEVERITY = {
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low'
};

export const SEVERITY_WEIGHT = {
  critical: 18,
  high: 10,
  medium: 5,
  low: 2
};

export const SEVERITY_RANK = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1
};

export const DOMAIN = {
  FILESYSTEM: 'filesystem',
  CLOUD_IAM: 'cloud_iam',
  KUBERNETES: 'kubernetes',
  CONTAINER_GIT: 'container_git'
};

export const DOMAIN_LABELS = {
  filesystem: 'Filesystem & OS',
  cloud_iam: 'Cloud IAM & IaC',
  kubernetes: 'Kubernetes RBAC',
  container_git: 'Git & Containers'
};

/**
 * Create a deterministic finding ID from ruleId, relativePath, and location key.
 */
export function makeFindingId(ruleId, relativePath, locator = '') {
  const hash = crypto
    .createHash('sha1')
    .update(`${ruleId}::${relativePath}::${locator}`)
    .digest('hex')
    .slice(0, 10);
  return `${ruleId}-${hash}`;
}

/**
 * Create a standardized Finding object.
 */
export function createFinding({
  ruleId,
  title,
  domain,
  severity,
  filePath,
  relativePath,
  line = 1,
  locator = '',
  description,
  recommendation,
  currentState,
  targetState,
  cwe = '',
  cis = '',
  autoFixable = true,
  fixStrategy = null,
  fixMeta = {}
}) {
  return {
    id: makeFindingId(ruleId, relativePath, `${line}:${locator}`),
    ruleId,
    title,
    domain,
    domainLabel: DOMAIN_LABELS[domain] || domain,
    severity,
    filePath,
    relativePath,
    line,
    locator,
    description,
    recommendation,
    currentState,
    targetState,
    cwe,
    cis,
    autoFixable,
    fixStrategy,
    fixMeta,
    status: 'open'
  };
}

/**
 * Compute security posture score (0-100) and summary metrics.
 */
export function computeSummary(findings) {
  const counts = {
    total: findings.length,
    open: 0,
    fixed: 0,
    ignored: 0,
    autoFixableOpen: 0,
    bySeverity: { critical: 0, high: 0, medium: 0, low: 0 },
    byDomain: {
      filesystem: 0,
      cloud_iam: 0,
      kubernetes: 0,
      container_git: 0
    }
  };

  let penalty = 0;
  for (const f of findings) {
    if (f.status === 'fixed') {
      counts.fixed += 1;
      continue;
    }
    if (f.status === 'ignored') {
      counts.ignored += 1;
      continue;
    }
    counts.open += 1;
    if (f.autoFixable) counts.autoFixableOpen += 1;
    if (counts.bySeverity[f.severity] !== undefined) {
      counts.bySeverity[f.severity] += 1;
    }
    if (counts.byDomain[f.domain] !== undefined) {
      counts.byDomain[f.domain] += 1;
    }
    penalty += SEVERITY_WEIGHT[f.severity] || 2;
  }

  const score = Math.max(0, Math.min(100, Math.round(100 - Math.min(100, penalty * 0.9))));
  let posture = 'Hardened';
  if (score < 40) posture = 'Critical Risk';
  else if (score < 65) posture = 'At Risk';
  else if (score < 85) posture = 'Moderate';

  return {
    score,
    posture,
    ...counts
  };
}
