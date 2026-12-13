# PermGuard

**All-in-One Permission Misconfiguration Identification & Auto-Correction Platform**

PermGuard scans **OS Filesystem ACLs**, **Cloud IAM & IaC Policies**, **Kubernetes RBAC & Workloads**, and **Git / Container Configurations** to identify excessive privileges, preview least-privilege diffs, apply safe auto-corrections with atomic backup snapshots, and support one-click rollback.

## Capabilities

- **OS & Filesystem Permissions (`icacls` / POSIX `stat` & `chmod`)**: Detects overly permissive file/folder ACLs (`Everyone`, `Users`, `Authenticated Users`), `chmod 777`/`666` patterns, and unignored secrets in `.gitignore`.
- **Cloud IAM & Terraform**: Identifies wildcard admin (`*:*`), service-wide wildcards (`iam:*`, `s3:*`), public `Principal: "*"` without `Condition`, privilege escalation actions, public GCP `allUsers` bindings, public Terraform S3 ACLs, and `0.0.0.0/0` security group rules.
- **Kubernetes RBAC & Pod Security**: Flags wildcard `Role`/`ClusterRole` permissions, `cluster-admin` / `system:authenticated` bindings, unscoped `secrets` access, and `privileged: true` / `runAsUser: 0` containers.
- **Git & Containers**: Detects `USER root` and hardcoded secrets in `Dockerfile`, privileged mode / host network / `docker.sock` mounts in `docker-compose.yml`, and plaintext credentials in `.git/config` or `.npmrc`.
- **Safe Remediation & Rollback**: Creates `.permguard-backups/<snapshotId>/` snapshots (including Windows DACL `.acl` backups via `icacls /save`) before modifying files, allowing full one-click rollback.
- **Interactive Web Dashboard + REST API + CLI**: Zero-dependency Node.js (>=20) application with a live Policy Analyzer, Diff Inspector, Rulebook, and Markdown/HTML/JSON report exporter.

## Quick Start

```bash
# Run automated test suite
npm test

# Start the Web Dashboard (auto-creates sample-workspace if missing)
npm start
# Open http://127.0.0.1:4310

# CLI Usage
node bin/permguard.js init-lab ./sample-workspace
node bin/permguard.js scan ./sample-workspace
node bin/permguard.js fix ./sample-workspace --all
node bin/permguard.js report ./sample-workspace --format md --out ./PERMISSIONS_AUDIT_REPORT.md
node bin/permguard.js rollback <snapshotId> --dir ./sample-workspace
```
