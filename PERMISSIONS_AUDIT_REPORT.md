# PermGuard — Permission Misconfiguration Audit & Correction Report

- **Target Workspace:** `C:\Users\dynam\.gemini\antigravity\scratch\permguard\sample-workspace`
- **Scanned At:** 2026-12-13T07:36:57.097Z
- **Files Scanned:** 12 (120 ms)
- **Security Posture Score:** **100/100** (Hardened)
- **Findings:** 0 open (0 Critical, 0 High, 0 Medium, 0 Low) | 0 fixed | 0 ignored

## Findings Summary

| ID | Severity | Domain | File | Current State | Recommendation | Status |
|---|---|---|---|---|---|---|

## Remediation & Change Documentation

### Snapshot `snap-2026-12-13T07-36-56-649Z-5fbf57`
- **Applied At:** 2026-12-13T07:36:56.650Z
- **Status:** Active

- `GIT-001` (.npmrc): **fixed** — Applied redact_npmrc_token
- `IAM-001` (aws/admin-policy.json): **fixed** — Applied iam_json_fix
- `IAM-002` (aws/admin-policy.json): **fixed** — Applied iam_json_fix
- `IAM-004` (aws/admin-policy.json): **fixed** — Applied iam_json_fix
- `IAM-003` (aws/s3-public-policy.json): **fixed** — Applied iam_json_fix
- `CNT-002` (docker-compose.yml): **fixed** — Applied compose_harden
- `CNT-002` (docker-compose.yml): **fixed** — Applied compose_harden
- `CNT-002` (docker-compose.yml): **fixed** — Applied compose_harden
- `CNT-002` (docker-compose.yml): **fixed** — Applied compose_harden
- `CNT-003` (Dockerfile): **fixed** — Applied dockerfile_strip_secret
- `FS-002` (Dockerfile): **fixed** — Applied replace_chmod_777
- `CNT-001` (Dockerfile): **fixed** — Applied dockerfile_non_root_user
- `IAM-003` (gcp/iam-policy.json): **fixed** — Applied gcp_iam_fix
- `K8S-001` (k8s/rbac-and-pod.yaml): **fixed** — Applied k8s_rbac_least_privilege
- `K8S-002` (k8s/rbac-and-pod.yaml): **fixed** — Applied k8s_fix_binding
- `K8S-003` (k8s/rbac-and-pod.yaml): **fixed** — Applied k8s_scope_secrets
- `K8S-003` (k8s/rbac-and-pod.yaml): **unchanged** — Pattern already remediated or not matched
- `K8S-004` (k8s/rbac-and-pod.yaml): **fixed** — Applied k8s_harden_security_context
- `K8S-004` (k8s/rbac-and-pod.yaml): **unchanged** — Pattern already remediated or not matched
- `TF-001` (terraform/main.tf): **fixed** — Applied tf_s3_private_acl
- `IAM-001` (terraform/main.tf): **fixed** — Applied tf_iam_least_privilege
- `TF-002` (terraform/main.tf): **fixed** — Applied tf_restrict_cidr
- `FS-002` (scripts/setup.sh): **fixed** — Applied replace_chmod_777
- `FS-002` (scripts/setup.sh): **fixed** — Applied replace_chmod_777
- `FS-003` (.gitignore): **fixed** — Applied update_gitignore
