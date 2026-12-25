# Unified Cloud Architecture Definition Language (UCADL) in MangoPanel

MangoPanel includes a built-in, zero-dependency **Unified Cloud Architecture Definition Language (UCADL)** semantic compiler and migration engine (`mangopanel/cadl/`). It enables administrators to define hosting infrastructure—plans, accounts, storage quotas, websites, databases, mailboxes, DNS zones, and cron schedules—in a vendor-neutral declarative DSL, compile it to multiple Infrastructure-as-Code (IaC) backends, analyze portability and semantic fidelity, and perform idempotent live migrations.

## Compiler Pipeline

```text
UCADL Source (.cadl)
  -> Lexer & Recursive-Descent Parser (AST)
  -> Semantic IR Builder (Typed Nodes, Dependency Edges, Constraints, Lifecycle)
  -> Provider Capability Mapper (EXACT, COMPOSED, PARTIAL, DEGRADED, UNSUPPORTED, PROVIDER_SPECIFIC)
  -> Backend Lowering (mangopanel | terraform_aws | docker_compose | kubernetes)
  -> Portability & Semantic Fidelity Report + Migration Plan
```

## Supported Constructs

- `architecture <name> { ... }` or `deploy <name> { ... }`: Root specification block.
- `requirement <name> { availability, max_latency_ms, cost_class, compliance }`: Non-functional SLO constraints.
- `plan <name> { cpu_limit, service_cpu_limit, total_cpu_limit, memory_mb, storage_mb, inode_limit, max_websites, max_databases, max_mailboxes, max_cron_jobs, daily_email_limit, backup_retention_days, backup_schedule, bandwidth_limit_gb, server_location }`: Hosting plan resource boundaries.
- `account <name> { username, plan, base_path, status, php_workers_mode }`: Isolated hosting account.
- `storage <name> { kind, account, capacity_mb, inodes, backup_schedule, retention_days, public_read }`: Storage quota or volume/object bucket.
- `site <name> { domain, account, document_root, php_version, ssl_status, status }`: Website virtual host.
- `workload <name> { runtime, image, capacity, instances, network }`: Generic portable compute workload.
- `data_service <name> { kind, engine, mode, account, db_name, charset, network }`: Relational database or cache service.
- `mailbox <name> { address, account, quota_mb }`: Email mailbox.
- `dns_zone <name> { domain, account, provider }`: Authoritative DNS zone.
- `schedule <name> { account, command, cron, enabled }`: Scheduled cron job.
- `network <name> { exposure }` & `endpoint <name> { target, protocol, exposure }`: Network boundaries and ingress endpoints.
- `extension <name> { provider, ... }`: Explicit provider-specific block (flagged in portability diagnostics).

## Admin API Endpoints

All endpoints require an authenticated Admin session (and `system.manage` for `migrate`):

- `GET /api/admin/cadl/overview`: Returns supported targets and sample UCADL templates.
- `POST /api/admin/cadl/parse`: Parses UCADL source into AST and Semantic IR.
- `POST /api/admin/cadl/compile`: Compiles UCADL for `target` (`mangopanel`, `terraform_aws`, `docker_compose`, `kubernetes`) and returns generated IaC plus portability/fidelity scores.
- `GET /api/admin/cadl/export`: Exports live MangoPanel state (plans, accounts, storage, sites, databases, mailboxes, DNS zones, cron jobs) into UCADL source.
- `POST /api/admin/cadl/migrate`: Executes a dry-run (`dry_run: true`) or live idempotent migration (`dry_run: false`) into MangoPanel.

## Admin UI

Open **System -> Cloud DSL & Migration** in the MangoPanel Admin Panel (`/admin#cadl`) to edit UCADL, export live state, run portability analysis, generate Terraform/Docker Compose/Kubernetes manifests, or preview and apply migrations.
