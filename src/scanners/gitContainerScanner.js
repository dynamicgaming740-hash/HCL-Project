import fs from 'node:fs/promises';
import { createFinding, DOMAIN, SEVERITY } from '../core/models.js';
import { findLineNumber } from '../core/fileWalker.js';
import { parseYamlDocuments } from '../parsers/yamlParser.js';

const SECRET_ENV_RE = /^\s*(ENV|ARG)\s+([A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*)\s*(?:=|\s+)\s*([^\s#]+)/gim;

export function scanDockerfileContent(content, filePath, relativePath) {
  const findings = [];
  const lines = content.split(/\r?\n/);

  // 1. Check USER instruction
  let lastUser = null;
  let lastUserLine = 1;
  lines.forEach((rawLine, idx) => {
    const trimmed = rawLine.trim();
    if (/^USER\s+/i.test(trimmed)) {
      lastUser = trimmed.replace(/^USER\s+/i, '').trim();
      lastUserLine = idx + 1;
    }
  });

  if (!lastUser || /^(root|0)(:root|:0)?$/i.test(lastUser)) {
    findings.push(
      createFinding({
        ruleId: 'CNT-001',
        title: lastUser
          ? `Dockerfile Explicitly Runs as Root (${lastUser})`
          : 'Dockerfile Missing Non-Root USER Instruction',
        domain: DOMAIN.CONTAINER_GIT,
        severity: SEVERITY.HIGH,
        filePath,
        relativePath,
        line: lastUser ? lastUserLine : lines.length,
        locator: 'dockerfile-root-user',
        description: lastUser
          ? `Dockerfile sets "USER ${lastUser}" on line ${lastUserLine}, granting root privileges inside container.`
          : 'Dockerfile omits a non-root USER instruction, causing the container to default to UID 0 (root).',
        recommendation: 'Run the container process as an unprivileged UID (e.g., USER 10001).',
        currentState: lastUser ? `USER ${lastUser}` : 'No USER instruction (defaults to root)',
        targetState: 'USER 10001',
        cwe: 'CWE-250',
        cis: 'CIS-DOC-4.1',
        autoFixable: true,
        fixStrategy: 'dockerfile_non_root_user',
        fixMeta: { hasUserRoot: Boolean(lastUser), line: lastUserLine }
      })
    );
  }

  // 2. Check hardcoded secrets in ENV / ARG
  let match;
  SECRET_ENV_RE.lastIndex = 0;
  while ((match = SECRET_ENV_RE.exec(content)) !== null) {
    const varName = match[2];
    const value = match[3].replace(/^['"]|['"]$/g, '');
    if (!value || value.startsWith('$') || value === 'changeme_placeholder') continue;
    const line = findLineNumber(content, match[0], match.index);
    findings.push(
      createFinding({
        ruleId: 'CNT-003',
        title: `Hardcoded Secret in Dockerfile ${match[1].toUpperCase()} (${varName})`,
        domain: DOMAIN.CONTAINER_GIT,
        severity: SEVERITY.CRITICAL,
        filePath,
        relativePath,
        line,
        locator: `dockerfile-secret-${varName}-${line}`,
        description: `Dockerfile embeds a literal secret value for ${varName} on line ${line}.`,
        recommendation: 'Remove hardcoded credentials from Dockerfile and pass them securely at runtime.',
        currentState: `${match[1]} ${varName}=***`,
        targetState: `# Removed hardcoded ${varName}; inject via runtime secret`,
        cwe: 'CWE-798',
        cis: 'CIS-DOC-4.10',
        autoFixable: true,
        fixStrategy: 'dockerfile_strip_secret',
        fixMeta: { line, varName }
      })
    );
  }

  return findings;
}

export function scanDockerComposeContent(content, filePath, relativePath) {
  const findings = [];
  const docs = parseYamlDocuments(content);

  for (const { doc } of docs) {
    if (!doc || typeof doc !== 'object' || !doc.services || typeof doc.services !== 'object') {
      continue;
    }

    for (const [svcName, svc] of Object.entries(doc.services)) {
      if (!svc || typeof svc !== 'object') continue;

      if (svc.privileged === true) {
        findings.push(
          createFinding({
            ruleId: 'CNT-002',
            title: `Docker Compose Service "${svcName}" Runs in Privileged Mode`,
            domain: DOMAIN.CONTAINER_GIT,
            severity: SEVERITY.HIGH,
            filePath,
            relativePath,
            line: findLineNumber(content, 'privileged: true'),
            locator: `compose-${svcName}-privileged`,
            description: `Service "${svcName}" sets privileged: true, giving full host kernel & device access.`,
            recommendation: 'Set privileged: false and grant only minimal required capabilities.',
            currentState: 'privileged: true',
            targetState: 'privileged: false',
            cwe: 'CWE-250',
            cis: 'CIS-DOC-5.4',
            autoFixable: true,
            fixStrategy: 'compose_harden',
            fixMeta: { svcName, issue: 'privileged' }
          })
        );
      }

      if (svc.network_mode === 'host') {
        findings.push(
          createFinding({
            ruleId: 'CNT-002',
            title: `Docker Compose Service "${svcName}" Uses Host Network Mode`,
            domain: DOMAIN.CONTAINER_GIT,
            severity: SEVERITY.MEDIUM,
            filePath,
            relativePath,
            line: findLineNumber(content, 'network_mode'),
            locator: `compose-${svcName}-hostnet`,
            description: `Service "${svcName}" shares the host network stack (network_mode: host).`,
            recommendation: 'Use an isolated bridge network instead of network_mode: host.',
            currentState: 'network_mode: host',
            targetState: 'network_mode: bridge',
            cwe: 'CWE-250',
            cis: 'CIS-DOC-5.9',
            autoFixable: true,
            fixStrategy: 'compose_harden',
            fixMeta: { svcName, issue: 'network_mode' }
          })
        );
      }

      const capAdd = Array.isArray(svc.cap_add) ? svc.cap_add : [];
      if (capAdd.some((c) => ['ALL', 'SYS_ADMIN', 'NET_ADMIN'].includes(String(c).toUpperCase()))) {
        findings.push(
          createFinding({
            ruleId: 'CNT-002',
            title: `Docker Compose Service "${svcName}" Adds Dangerous Capabilities (${capAdd.join(', ')})`,
            domain: DOMAIN.CONTAINER_GIT,
            severity: SEVERITY.HIGH,
            filePath,
            relativePath,
            line: findLineNumber(content, 'cap_add'),
            locator: `compose-${svcName}-capadd`,
            description: `Service "${svcName}" adds high-risk Linux capabilities [${capAdd.join(', ')}].`,
            recommendation: 'Drop ALL capabilities and remove SYS_ADMIN/ALL from cap_add.',
            currentState: `cap_add: ${JSON.stringify(capAdd)}`,
            targetState: 'Remove dangerous cap_add entries',
            cwe: 'CWE-250',
            cis: 'CIS-DOC-5.3',
            autoFixable: true,
            fixStrategy: 'compose_harden',
            fixMeta: { svcName, issue: 'cap_add' }
          })
        );
      }

      const volumes = Array.isArray(svc.volumes) ? svc.volumes : [];
      if (volumes.some((v) => String(v).includes('/var/run/docker.sock'))) {
        findings.push(
          createFinding({
            ruleId: 'CNT-002',
            title: `Docker Compose Service "${svcName}" Mounts Docker Socket`,
            domain: DOMAIN.CONTAINER_GIT,
            severity: SEVERITY.CRITICAL,
            filePath,
            relativePath,
            line: findLineNumber(content, 'docker.sock'),
            locator: `compose-${svcName}-sock`,
            description: `Mounting /var/run/docker.sock into "${svcName}" grants root-equivalent control over the host.`,
            recommendation: 'Remove docker.sock bind mount or use a restricted read-only socket proxy.',
            currentState: '/var/run/docker.sock mounted',
            targetState: 'Docker socket mount removed',
            cwe: 'CWE-250',
            cis: 'CIS-DOC-5.31',
            autoFixable: true,
            fixStrategy: 'compose_harden',
            fixMeta: { svcName, issue: 'docker_sock' }
          })
        );
      }
    }
  }

  return findings;
}

export function scanGitAndAuthConfigs(content, filePath, relativePath, fileName) {
  const findings = [];

  // .git/config embedded credentials in remote URLs
  if (relativePath.endsWith('.git/config') || fileName === 'git-config') {
    const urlCredRe = /(url\s*=\s*https?:\/\/)([^:\s@]+:[^@\s]+@)([^\s]+)/gi;
    let match;
    while ((match = urlCredRe.exec(content)) !== null) {
      const line = findLineNumber(content, match[0], match.index);
      findings.push(
        createFinding({
          ruleId: 'GIT-001',
          title: 'Embedded Credentials in Git Remote URL',
          domain: DOMAIN.CONTAINER_GIT,
          severity: SEVERITY.CRITICAL,
          filePath,
          relativePath,
          line,
          locator: `git-url-cred-${line}`,
          description: `Git remote URL on line ${line} embeds plaintext username/token credentials.`,
          recommendation: 'Strip inline credentials from the remote URL and configure a credential helper.',
          currentState: `${match[1]}***:***@${match[3]}`,
          targetState: `${match[1]}${match[3]}`,
          cwe: 'CWE-798',
          cis: 'CIS-SCM-2.1',
          autoFixable: true,
          fixStrategy: 'strip_git_url_creds',
          fixMeta: { line }
        })
      );
    }
  }

  // .npmrc / .pypirc plaintext token
  if (fileName === '.npmrc' || fileName === '.pypirc') {
    const tokenRe = /^([^\r\n#]*(?:_authToken|_password|password)\s*=\s*)([^\r\n$][^\r\n]*)$/gim;
    let match;
    while ((match = tokenRe.exec(content)) !== null) {
      const val = match[2].trim();
      if (!val || val.startsWith('${')) continue;
      const line = findLineNumber(content, match[0], match.index);
      findings.push(
        createFinding({
          ruleId: 'GIT-001',
          title: `Plaintext Auth Token in ${fileName}`,
          domain: DOMAIN.CONTAINER_GIT,
          severity: SEVERITY.CRITICAL,
          filePath,
          relativePath,
          line,
          locator: `auth-token-${line}`,
          description: `${fileName} stores a hardcoded authentication token on line ${line}.`,
          recommendation: 'Reference an environment variable (e.g., ${NPM_TOKEN}) instead of a literal token.',
          currentState: `${match[1]}***`,
          targetState: `${match[1]}\${NPM_TOKEN}`,
          cwe: 'CWE-798',
          cis: 'CIS-SCM-2.2',
          autoFixable: true,
          fixStrategy: 'redact_npmrc_token',
          fixMeta: { line }
        })
      );
    }
  }

  return findings;
}

export async function scanGitAndContainers(files) {
  const findings = [];

  for (const file of files) {
    if (/^dockerfile/i.test(file.name)) {
      try {
        const content = await fs.readFile(file.filePath, 'utf8');
        findings.push(...scanDockerfileContent(content, file.filePath, file.relativePath));
      } catch {
        // ignore
      }
    } else if (/^docker-compose.*\.ya?ml$/i.test(file.name)) {
      try {
        const content = await fs.readFile(file.filePath, 'utf8');
        findings.push(...scanDockerComposeContent(content, file.filePath, file.relativePath));
      } catch {
        // ignore
      }
    } else if (
      file.relativePath.endsWith('.git/config') ||
      file.name === '.npmrc' ||
      file.name === '.pypirc'
    ) {
      try {
        const content = await fs.readFile(file.filePath, 'utf8');
        findings.push(...scanGitAndAuthConfigs(content, file.filePath, file.relativePath, file.name));
      } catch {
        // ignore
      }
    }
  }

  return findings;
}
