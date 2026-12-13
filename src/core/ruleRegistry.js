import { DOMAIN, SEVERITY } from './models.js';

export const RULES = [
  // Filesystem & OS
  {
    id: 'FS-001',
    domain: DOMAIN.FILESYSTEM,
    severity: SEVERITY.CRITICAL,
    title: 'Sensitive Credential or Private Key Over-Permissive ACL',
    cwe: 'CWE-732',
    cis: 'CIS-FS-1.1',
    autoFixable: true,
    description: 'Private keys, .env files, or credential files grant read/write access to broad groups (Everyone, Users, or world-readable).',
    remediation: 'Restrict file ACLs exclusively to the owning user account and remove inherited group/world permissions.'
  },
  {
    id: 'FS-002',
    domain: DOMAIN.FILESYSTEM,
    severity: SEVERITY.HIGH,
    title: 'World-Writable Permission Pattern (chmod 777 / 666)',
    cwe: 'CWE-732',
    cis: 'CIS-FS-2.4',
    autoFixable: true,
    description: 'Scripts or configs explicitly set world-writable permissions (777, a+rwx, 0777, 666), allowing arbitrary tampering.',
    remediation: 'Replace 777/a+rwx with least-privilege modes such as 750 for directories/executables or 600 for secrets.'
  },
  {
    id: 'FS-003',
    domain: DOMAIN.FILESYSTEM,
    severity: SEVERITY.MEDIUM,
    title: 'Sensitive Secret File Not Excluded in .gitignore',
    cwe: 'CWE-200',
    cis: 'CIS-SCM-1.3',
    autoFixable: true,
    description: 'Environment or private key files exist in the workspace without matching exclusion rules in .gitignore.',
    remediation: 'Add .env, *.pem, *.key, id_rsa, and credentials.json patterns to .gitignore.'
  },

  // Cloud IAM & IaC
  {
    id: 'IAM-001',
    domain: DOMAIN.CLOUD_IAM,
    severity: SEVERITY.CRITICAL,
    title: 'IAM Policy Grants Full Administrative Wildcard (*:*)',
    cwe: 'CWE-269',
    cis: 'CIS-AWS-1.16',
    autoFixable: true,
    description: 'An IAM policy statement allows Action: "*" on Resource: "*", granting unrestricted administrative control.',
    remediation: 'Replace wildcard Action/Resource with explicit service actions and scoped resource ARNs.'
  },
  {
    id: 'IAM-002',
    domain: DOMAIN.CLOUD_IAM,
    severity: SEVERITY.HIGH,
    title: 'IAM Policy Uses Service-Wide Wildcard Action',
    cwe: 'CWE-250',
    cis: 'CIS-AWS-1.22',
    autoFixable: true,
    description: 'Statement grants all actions within a sensitive service (e.g., iam:*, s3:*, sts:*, kms:*) on wildcard resources.',
    remediation: 'Scope service wildcard to specific read/write operations required by the workload.'
  },
  {
    id: 'IAM-003',
    domain: DOMAIN.CLOUD_IAM,
    severity: SEVERITY.CRITICAL,
    title: 'Public or Unconditional Wildcard Principal (*)',
    cwe: 'CWE-284',
    cis: 'CIS-AWS-2.1.5',
    autoFixable: true,
    description: 'Resource/Trust policy sets Principal to "*" without a restrictive Condition, exposing resources publicly.',
    remediation: 'Restrict Principal to specific account/role ARNs or enforce aws:PrincipalOrgID / aws:SourceAccount conditions.'
  },
  {
    id: 'IAM-004',
    domain: DOMAIN.CLOUD_IAM,
    severity: SEVERITY.HIGH,
    title: 'IAM Privilege Escalation Action on Wildcard Resource',
    cwe: 'CWE-269',
    cis: 'CIS-AWS-1.15',
    autoFixable: true,
    description: 'Allows privilege-escalation actions (iam:PassRole, iam:CreatePolicyVersion, iam:AttachUserPolicy) on "*".',
    remediation: 'Restrict Resource to explicit target role/policy ARN prefixes and require MFA condition.'
  },
  {
    id: 'TF-001',
    domain: DOMAIN.CLOUD_IAM,
    severity: SEVERITY.CRITICAL,
    title: 'Terraform S3 Bucket Configured with Public ACL',
    cwe: 'CWE-732',
    cis: 'CIS-AWS-2.1.5',
    autoFixable: true,
    description: 'Terraform resource configures acl = "public-read" or "public-read-write", exposing bucket objects publicly.',
    remediation: 'Set acl = "private" and enable aws_s3_bucket_public_access_block.'
  },
  {
    id: 'TF-002',
    domain: DOMAIN.CLOUD_IAM,
    severity: SEVERITY.HIGH,
    title: 'Terraform Security Group Open to 0.0.0.0/0 on Sensitive Port',
    cwe: 'CWE-284',
    cis: 'CIS-AWS-5.2',
    autoFixable: true,
    description: 'Ingress rule allows 0.0.0.0/0 (entire internet) to SSH (22), RDP (3389), database, or all ports.',
    remediation: 'Restrict cidr_blocks to corporate VPN/VPC CIDR ranges (e.g., 10.0.0.0/8).'
  },

  // Kubernetes RBAC & Workloads
  {
    id: 'K8S-001',
    domain: DOMAIN.KUBERNETES,
    severity: SEVERITY.CRITICAL,
    title: 'Kubernetes RBAC Role Grants Wildcard Verbs or Resources',
    cwe: 'CWE-269',
    cis: 'CIS-K8S-5.1.3',
    autoFixable: true,
    description: 'Role or ClusterRole contains "*" in verbs, resources, or apiGroups, violating least privilege.',
    remediation: 'Enumerate exact allowed verbs (e.g., ["get", "list"]) and specific resources.'
  },
  {
    id: 'K8S-002',
    domain: DOMAIN.KUBERNETES,
    severity: SEVERITY.CRITICAL,
    title: 'Dangerous Cluster-Admin or Unauthenticated RoleBinding',
    cwe: 'CWE-269',
    cis: 'CIS-K8S-5.1.1',
    autoFixable: true,
    description: 'RoleBinding/ClusterRoleBinding binds cluster-admin or assigns permissions to system:unauthenticated / system:authenticated.',
    remediation: 'Bind a scoped custom Role/ClusterRole to a dedicated service account or named group.'
  },
  {
    id: 'K8S-003',
    domain: DOMAIN.KUBERNETES,
    severity: SEVERITY.HIGH,
    title: 'Kubernetes RBAC Grants Broad Access to Secrets',
    cwe: 'CWE-522',
    cis: 'CIS-K8S-5.1.2',
    autoFixable: true,
    description: 'RBAC rule grants list/watch/get or wildcard access to Cluster/Namespace Secrets.',
    remediation: 'Scope Secret access to explicit resourceNames or read-only ConfigMaps where secrets are unnecessary.'
  },
  {
    id: 'K8S-004',
    domain: DOMAIN.KUBERNETES,
    severity: SEVERITY.HIGH,
    title: 'Kubernetes Container Runs Privileged or as Root',
    cwe: 'CWE-250',
    cis: 'CIS-K8S-5.2.1',
    autoFixable: true,
    description: 'Workload sets privileged: true, allowPrivilegeEscalation: true, or runAsUser: 0.',
    remediation: 'Set privileged: false, allowPrivilegeEscalation: false, and runAsNonRoot: true.'
  },

  // Git & Containers
  {
    id: 'CNT-001',
    domain: DOMAIN.CONTAINER_GIT,
    severity: SEVERITY.HIGH,
    title: 'Dockerfile Runs Container as Root User',
    cwe: 'CWE-250',
    cis: 'CIS-DOC-4.1',
    autoFixable: true,
    description: 'Dockerfile explicitly specifies USER root/0 or omits a non-root USER instruction.',
    remediation: 'Add or update USER to a dedicated non-root UID (e.g., USER 10001).'
  },
  {
    id: 'CNT-002',
    domain: DOMAIN.CONTAINER_GIT,
    severity: SEVERITY.HIGH,
    title: 'Docker Compose Grants Privileged Mode or Host Escape',
    cwe: 'CWE-250',
    cis: 'CIS-DOC-5.4',
    autoFixable: true,
    description: 'docker-compose service uses privileged: true, network_mode: host, or mounts /var/run/docker.sock.',
    remediation: 'Set privileged: false, remove dangerous host capabilities, and avoid mounting docker.sock.'
  },
  {
    id: 'CNT-003',
    domain: DOMAIN.CONTAINER_GIT,
    severity: SEVERITY.CRITICAL,
    title: 'Hardcoded Secret or Credential in Dockerfile / Config',
    cwe: 'CWE-798',
    cis: 'CIS-DOC-4.10',
    autoFixable: true,
    description: 'Dockerfile ENV/ARG or package config (.npmrc/.git/config) contains plaintext passwords or auth tokens.',
    remediation: 'Replace hardcoded secrets with build-time secrets or environment variable references.'
  },
  {
    id: 'GIT-001',
    domain: DOMAIN.CONTAINER_GIT,
    severity: SEVERITY.CRITICAL,
    title: 'Embedded Credentials in Git Remote URL or Auth Config',
    cwe: 'CWE-798',
    cis: 'CIS-SCM-2.1',
    autoFixable: true,
    description: '.git/config or .npmrc stores plaintext tokens or basic-auth credentials inside URLs/configs.',
    remediation: 'Strip inline credentials from remote URLs and use credential helpers or env token substitution.'
  }
];

export function getRuleById(id) {
  return RULES.find((r) => r.id === id) || null;
}
