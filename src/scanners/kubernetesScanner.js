import fs from 'node:fs/promises';
import { createFinding, DOMAIN, SEVERITY } from '../core/models.js';
import { findLineNumber } from '../core/fileWalker.js';
import { parseYamlDocuments } from '../parsers/yamlParser.js';

function asArray(val) {
  if (val === undefined || val === null) return [];
  return Array.isArray(val) ? val : [val];
}

export function scanKubernetesYamlContent(content, filePath, relativePath) {
  const findings = [];
  const docs = parseYamlDocuments(content);

  for (let docIdx = 0; docIdx < docs.length; docIdx++) {
    const { doc, startLine } = docs[docIdx];
    if (!doc || typeof doc !== 'object') continue;

    const kind = String(doc.kind || '');
    const name = doc.metadata?.name || `doc-${docIdx}`;

    // 1. Role / ClusterRole checks
    if (kind === 'Role' || kind === 'ClusterRole') {
      const rules = asArray(doc.rules);
      rules.forEach((rule, ruleIdx) => {
        if (!rule || typeof rule !== 'object') return;
        const verbs = asArray(rule.verbs).map(String);
        const resources = asArray(rule.resources).map(String);
        const apiGroups = asArray(rule.apiGroups).map(String);

        if (verbs.includes('*') || resources.includes('*') || apiGroups.includes('*')) {
          const line = findLineNumber(content, verbs.includes('*') ? '"*"' : '*', 0) || startLine;
          findings.push(
            createFinding({
              ruleId: 'K8S-001',
              title: `K8s ${kind} "${name}" Uses Wildcard RBAC Permissions`,
              domain: DOMAIN.KUBERNETES,
              severity: SEVERITY.CRITICAL,
              filePath,
              relativePath,
              line: Math.max(startLine, line),
              locator: `k8s-${kind}-${name}-rule-${ruleIdx}-wildcard`,
              description: `${kind} "${name}" rule[${ruleIdx}] grants wildcard access (apiGroups: ${JSON.stringify(apiGroups)}, resources: ${JSON.stringify(resources)}, verbs: ${JSON.stringify(verbs)}).`,
              recommendation: 'Replace "*" with explicit apiGroups, resources, and least-privilege verbs (e.g., ["get", "list"]).',
              currentState: `verbs: ${JSON.stringify(verbs)}, resources: ${JSON.stringify(resources)}`,
              targetState: 'verbs: ["get", "list"] on scoped non-secret resources',
              cwe: 'CWE-269',
              cis: 'CIS-K8S-5.1.3',
              autoFixable: true,
              fixStrategy: 'k8s_rbac_least_privilege',
              fixMeta: { kind, name, ruleIdx }
            })
          );
        }

        // K8S-003: Secrets broad access
        if (resources.some((r) => r === 'secrets' || r === '*')) {
          const hasBroadSecretVerbs = verbs.some((v) =>
            ['*', 'get', 'list', 'watch', 'create', 'update', 'delete'].includes(v)
          );
          if (hasBroadSecretVerbs && !rule.resourceNames) {
            findings.push(
              createFinding({
                ruleId: 'K8S-003',
                title: `K8s ${kind} "${name}" Grants Unscoped Access to Secrets`,
                domain: DOMAIN.KUBERNETES,
                severity: SEVERITY.HIGH,
                filePath,
                relativePath,
                line: findLineNumber(content, 'secrets') || startLine,
                locator: `k8s-${kind}-${name}-rule-${ruleIdx}-secrets`,
                description: `${kind} "${name}" allows ${JSON.stringify(verbs)} on all "secrets" without resourceNames restriction.`,
                recommendation: 'Replace "secrets" with "configmaps" if secrets are not needed, or add explicit resourceNames.',
                currentState: `resources: ${JSON.stringify(resources)}, verbs: ${JSON.stringify(verbs)}`,
                targetState: 'Scoped resourceNames or configmaps read access',
                cwe: 'CWE-522',
                cis: 'CIS-K8S-5.1.2',
                autoFixable: true,
                fixStrategy: 'k8s_scope_secrets',
                fixMeta: { kind, name, ruleIdx }
              })
            );
          }
        }
      });
    }

    // 2. RoleBinding / ClusterRoleBinding checks
    if (kind === 'RoleBinding' || kind === 'ClusterRoleBinding') {
      const roleRefName = String(doc.roleRef?.name || '');
      const subjects = asArray(doc.subjects);
      const broadSubject = subjects.find(
        (s) =>
          s &&
          (s.name === 'system:unauthenticated' ||
            s.name === 'system:authenticated' ||
            s.name === 'default')
      );

      if (roleRefName === 'cluster-admin' || broadSubject) {
        findings.push(
          createFinding({
            ruleId: 'K8S-002',
            title: `Dangerous ${kind} "${name}" (${roleRefName === 'cluster-admin' ? 'cluster-admin' : broadSubject?.name})`,
            domain: DOMAIN.KUBERNETES,
            severity: SEVERITY.CRITICAL,
            filePath,
            relativePath,
            line: findLineNumber(content, roleRefName === 'cluster-admin' ? 'cluster-admin' : broadSubject?.name) || startLine,
            locator: `k8s-${kind}-${name}-binding`,
            description: `${kind} "${name}" binds role "${roleRefName}" to subject(s) ${JSON.stringify(subjects.map((s) => s.name))}.`,
            recommendation: 'Replace cluster-admin with a scoped custom Role/ClusterRole and bind to a dedicated ServiceAccount.',
            currentState: `roleRef: ${roleRefName}, subjects: ${subjects.map((s) => s.name).join(', ')}`,
            targetState: 'Scoped read-only RoleRef bound to dedicated service account',
            cwe: 'CWE-269',
            cis: 'CIS-K8S-5.1.1',
            autoFixable: true,
            fixStrategy: 'k8s_fix_binding',
            fixMeta: { kind, name, roleRefName }
          })
        );
      }
    }

    // 3. Workload securityContext checks (Pod, Deployment, DaemonSet, StatefulSet, Job)
    const podSpec =
      kind === 'Pod'
        ? doc.spec
        : doc.spec?.template?.spec || doc.spec?.jobTemplate?.spec?.template?.spec;

    if (podSpec && typeof podSpec === 'object') {
      const containers = [...asArray(podSpec.containers), ...asArray(podSpec.initContainers)];
      const podSec = podSpec.securityContext || {};

      if (podSpec.hostNetwork === true || podSpec.hostPID === true) {
        findings.push(
          createFinding({
            ruleId: 'K8S-004',
            title: `K8s ${kind} "${name}" Enables Host Namespace Sharing`,
            domain: DOMAIN.KUBERNETES,
            severity: SEVERITY.HIGH,
            filePath,
            relativePath,
            line: findLineNumber(content, podSpec.hostNetwork === true ? 'hostNetwork' : 'hostPID') || startLine,
            locator: `k8s-${kind}-${name}-hostns`,
            description: `${kind} "${name}" enables hostNetwork or hostPID, breaking pod isolation.`,
            recommendation: 'Set hostNetwork: false and hostPID: false.',
            currentState: `hostNetwork=${podSpec.hostNetwork}, hostPID=${podSpec.hostPID}`,
            targetState: 'hostNetwork: false, hostPID: false',
            cwe: 'CWE-250',
            cis: 'CIS-K8S-5.2.2',
            autoFixable: true,
            fixStrategy: 'k8s_harden_security_context',
            fixMeta: { kind, name }
          })
        );
      }

      for (const c of containers) {
        if (!c || typeof c !== 'object') continue;
        const sc = c.securityContext || {};
        const isPrivileged = sc.privileged === true;
        const isRoot = sc.runAsUser === 0 || podSec.runAsUser === 0;
        const allowsEsc = sc.allowPrivilegeEscalation === true;

        if (isPrivileged || isRoot || allowsEsc) {
          findings.push(
            createFinding({
              ruleId: 'K8S-004',
              title: `K8s Container "${c.name || 'container'}" Runs Privileged or as Root`,
              domain: DOMAIN.KUBERNETES,
              severity: SEVERITY.HIGH,
              filePath,
              relativePath,
              line: findLineNumber(content, isPrivileged ? 'privileged: true' : isRoot ? 'runAsUser: 0' : 'allowPrivilegeEscalation: true') || startLine,
              locator: `k8s-${kind}-${name}-container-${c.name || '0'}`,
              description: `Container "${c.name || 'app'}" in ${kind} "${name}" sets privileged=${sc.privileged}, runAsUser=${sc.runAsUser ?? podSec.runAsUser}, allowPrivilegeEscalation=${sc.allowPrivilegeEscalation}.`,
              recommendation: 'Set privileged: false, allowPrivilegeEscalation: false, and runAsNonRoot: true.',
              currentState: `privileged: ${Boolean(sc.privileged)}, runAsUser: ${sc.runAsUser ?? podSec.runAsUser ?? 'unset'}`,
              targetState: 'privileged: false, allowPrivilegeEscalation: false, runAsNonRoot: true',
              cwe: 'CWE-250',
              cis: 'CIS-K8S-5.2.1',
              autoFixable: true,
              fixStrategy: 'k8s_harden_security_context',
              fixMeta: { kind, name, containerName: c.name }
            })
          );
        }
      }
    }
  }

  return findings;
}

export async function scanKubernetes(files) {
  const findings = [];
  for (const file of files) {
    if (file.ext !== '.yaml' && file.ext !== '.yml') continue;
    if (/docker-compose/i.test(file.name)) continue;
    try {
      const content = await fs.readFile(file.filePath, 'utf8');
      if (!/apiVersion\s*:/i.test(content) || !/kind\s*:/i.test(content)) continue;
      findings.push(...scanKubernetesYamlContent(content, file.filePath, file.relativePath));
    } catch {
      // ignore
    }
  }
  return findings;
}
