"""Safe, idempotent UCADL -> MangoPanel migration and provisioning engine."""

from typing import Any, Dict, List, Optional

from .compiler import compile_ucadl


def _resolve_plan_id(conn, plan_ref: Optional[str]) -> Optional[int]:
    if not plan_ref:
        row = conn.execute("SELECT id FROM plans ORDER BY id ASC LIMIT 1").fetchone()
        return row["id"] if row else None
    row = conn.execute("SELECT id FROM plans WHERE name = ? OR LOWER(REPLACE(name, ' ', '_')) = LOWER(?)", (plan_ref, plan_ref)).fetchone()
    return row["id"] if row else None


def _resolve_account_id(conn, account_ref: Optional[str]) -> Optional[int]:
    if not account_ref:
        row = conn.execute("SELECT id FROM hosting_accounts ORDER BY id ASC LIMIT 1").fetchone()
        return row["id"] if row else None
    row = conn.execute("SELECT id FROM hosting_accounts WHERE username = ?", (account_ref,)).fetchone()
    return row["id"] if row else None


def migrate_ucadl_to_mangopanel(
    conn,
    source: str,
    dry_run: bool = True,
    default_user_id: Optional[int] = None,
) -> Dict[str, Any]:
    """Compile UCADL for MangoPanel and either preview (dry_run=True) or apply changes idempotently."""
    compiled = compile_ucadl(source, target="mangopanel")
    ir_nodes = compiled["ir"]["nodes"]
    evaluation = compiled["evaluation"]

    actions: List[Dict[str, Any]] = []
    errors: List[str] = []

    # Sort by topological rank
    rank_order = ["plan", "account", "storage", "site", "workload", "data_service", "dns_zone", "mailbox", "schedule"]
    rank_map = {k: i for i, k in enumerate(rank_order)}
    ordered_nodes = sorted(ir_nodes, key=lambda n: (rank_map.get(n["kind"], 99), n["name"]))

    # Track newly created names during dry-run or apply so dependent nodes resolve cleanly
    known_plans: Dict[str, int] = {}
    for r in conn.execute("SELECT id, name FROM plans").fetchall():
        known_plans[r["name"]] = r["id"]
        known_plans[r["name"].lower().replace(" ", "_")] = r["id"]

    known_accounts: Dict[str, int] = {
        r["username"]: r["id"] for r in conn.execute("SELECT id, username FROM hosting_accounts").fetchall()
    }

    default_node = conn.execute("SELECT id FROM nodes ORDER BY id ASC LIMIT 1").fetchone()
    default_node_id = default_node["id"] if default_node else None

    if default_user_id is None:
        u_row = conn.execute("SELECT id FROM users ORDER BY id ASC LIMIT 1").fetchone()
        default_user_id = u_row["id"] if u_row else None

    try:
        for node in ordered_nodes:
            kind = node["kind"]
            name = node["name"]
            attrs = node["attributes"]

            if kind == "plan":
                plan_name = str(attrs.get("name") or name)
                existing = conn.execute("SELECT id FROM plans WHERE name = ?", (plan_name,)).fetchone()
                fields = {
                    "cpu_limit": str(attrs.get("cpu_limit", "1")),
                    "service_cpu_limit": str(attrs.get("service_cpu_limit", "0.25")),
                    "total_cpu_limit": str(attrs.get("total_cpu_limit", "2")),
                    "memory_mb": int(attrs.get("memory_mb", 1024)),
                    "storage_mb": int(attrs.get("storage_mb", 10240)),
                    "inode_limit": int(attrs.get("inode_limit", 250000)),
                    "max_websites": int(attrs.get("max_websites", 5)),
                    "max_subdomains": int(attrs.get("max_subdomains", 10)),
                    "max_databases": int(attrs.get("max_databases", 5)),
                    "max_mailboxes": int(attrs.get("max_mailboxes", 10)),
                    "max_cron_jobs": int(attrs.get("max_cron_jobs", 10)),
                    "daily_email_limit": int(attrs.get("daily_email_limit", 200)),
                    "backup_retention_days": int(attrs.get("backup_retention_days", 14)),
                    "backup_schedule": str(attrs.get("backup_schedule", "daily")),
                    "bandwidth_limit_gb": int(attrs.get("bandwidth_limit_gb", 0)),
                    "server_location": str(attrs.get("server_location", "Asia (India)")),
                }
                if existing:
                    actions.append({"kind": "plan", "name": plan_name, "action": "update", "fields": fields})
                    if not dry_run:
                        conn.execute(
                            """
                            UPDATE plans
                            SET cpu_limit=?, service_cpu_limit=?, total_cpu_limit=?, memory_mb=?, storage_mb=?,
                                inode_limit=?, max_websites=?, max_subdomains=?, max_databases=?, max_mailboxes=?,
                                max_cron_jobs=?, daily_email_limit=?, backup_retention_days=?, backup_schedule=?,
                                bandwidth_limit_gb=?, server_location=?
                            WHERE id=?
                            """,
                            (*fields.values(), existing["id"]),
                        )
                    known_plans[name] = existing["id"]
                    known_plans[plan_name] = existing["id"]
                else:
                    actions.append({"kind": "plan", "name": plan_name, "action": "create", "fields": fields})
                    if not dry_run:
                        cur = conn.execute(
                            """
                            INSERT INTO plans (
                                name, cpu_limit, service_cpu_limit, total_cpu_limit, memory_mb, storage_mb,
                                inode_limit, max_websites, max_subdomains, max_databases, max_mailboxes,
                                max_cron_jobs, daily_email_limit, backup_retention_days, backup_schedule,
                                bandwidth_limit_gb, server_location
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (plan_name, *fields.values()),
                        )
                        known_plans[name] = cur.lastrowid
                        known_plans[plan_name] = cur.lastrowid
                    else:
                        known_plans[name] = -1
                        known_plans[plan_name] = -1

            elif kind == "account":
                username = str(attrs.get("username") or name)
                plan_ref = str(attrs.get("plan") or "")
                plan_id = known_plans.get(plan_ref) or _resolve_plan_id(conn, plan_ref)
                base_path = str(attrs.get("base_path") or f"/srv/mangopanel/accounts/{username}")
                status = str(attrs.get("status") or "active")
                php_mode = str(attrs.get("php_workers_mode") or "max_per_site")

                existing = conn.execute("SELECT id FROM hosting_accounts WHERE username = ?", (username,)).fetchone()
                if existing:
                    actions.append({"kind": "account", "name": username, "action": "update", "plan_ref": plan_ref})
                    if not dry_run and plan_id:
                        conn.execute(
                            "UPDATE hosting_accounts SET plan_id=?, status=?, php_workers_mode=? WHERE id=?",
                            (plan_id, status, php_mode, existing["id"]),
                        )
                    known_accounts[name] = existing["id"]
                    known_accounts[username] = existing["id"]
                else:
                    if not plan_id or not default_node_id or not default_user_id:
                        errors.append(f"Account '{username}' missing plan, node, or user context.")
                        continue
                    actions.append({"kind": "account", "name": username, "action": "create", "plan_ref": plan_ref})
                    if not dry_run:
                        cur = conn.execute(
                            """
                            INSERT INTO hosting_accounts (user_id, plan_id, node_id, username, base_path, status, php_workers_mode)
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                            """,
                            (default_user_id, plan_id, default_node_id, username, base_path, status, php_mode),
                        )
                        known_accounts[name] = cur.lastrowid
                        known_accounts[username] = cur.lastrowid
                    else:
                        known_accounts[name] = -1
                        known_accounts[username] = -1

            elif kind == "storage":
                acc_ref = str(attrs.get("account") or "")
                cap_mb = int(attrs.get("capacity_mb", 10240))
                inodes = int(attrs.get("inodes", 250000))
                actions.append({
                    "kind": "storage",
                    "name": name,
                    "action": "configure_quota",
                    "account": acc_ref,
                    "capacity_mb": cap_mb,
                    "inodes": inodes,
                })
                if not dry_run and acc_ref in known_accounts and known_accounts[acc_ref] > 0:
                    acc_row = conn.execute("SELECT plan_id FROM hosting_accounts WHERE id = ?", (known_accounts[acc_ref],)).fetchone()
                    if acc_row:
                        conn.execute(
                            "UPDATE plans SET storage_mb=?, inode_limit=? WHERE id=?",
                            (cap_mb, inodes, acc_row["plan_id"]),
                        )

            elif kind == "site":
                domain = str(attrs.get("domain") or name)
                acc_ref = str(attrs.get("account") or "")
                acc_id = known_accounts.get(acc_ref) or _resolve_account_id(conn, acc_ref)
                doc_root = str(attrs.get("document_root") or f"/var/www/{domain}/public_html")
                php_ver = str(attrs.get("php_version") or "8.3")
                ssl_status = str(attrs.get("ssl_status") or "missing")
                status = str(attrs.get("status") or "active")

                existing = conn.execute("SELECT id FROM websites WHERE domain = ?", (domain,)).fetchone()
                if existing:
                    actions.append({"kind": "site", "name": domain, "action": "update", "php_version": php_ver})
                    if not dry_run:
                        conn.execute(
                            "UPDATE websites SET document_root=?, php_version=?, ssl_status=?, status=? WHERE id=?",
                            (doc_root, php_ver, ssl_status, status, existing["id"]),
                        )
                else:
                    if not acc_id:
                        errors.append(f"Site '{domain}' could not resolve account '{acc_ref}'.")
                        continue
                    actions.append({"kind": "site", "name": domain, "action": "create", "account": acc_ref, "php_version": php_ver})
                    if not dry_run and acc_id > 0:
                        cur = conn.execute(
                            """
                            INSERT INTO websites (account_id, domain, document_root, php_version, ssl_status, status)
                            VALUES (?, ?, ?, ?, ?, ?)
                            """,
                            (acc_id, domain, doc_root, php_ver, ssl_status, status),
                        )
                        site_id = cur.lastrowid
                        dom_exists = conn.execute("SELECT id FROM domains WHERE name = ?", (domain,)).fetchone()
                        if not dom_exists:
                            conn.execute(
                                "INSERT INTO domains (account_id, name, kind, status, linked_website_id) VALUES (?, ?, 'managed', 'active', ?)",
                                (acc_id, domain, site_id),
                            )

            elif kind == "data_service":
                db_name = str(attrs.get("db_name") or name)
                acc_ref = str(attrs.get("account") or "")
                acc_id = known_accounts.get(acc_ref) or _resolve_account_id(conn, acc_ref)
                engine = str(attrs.get("engine") or "mariadb")
                db_user = str(attrs.get("username") or f"{db_name[:12]}_usr")
                existing = conn.execute("SELECT id FROM databases WHERE name = ?", (db_name,)).fetchone()
                if existing:
                    actions.append({"kind": "data_service", "name": db_name, "action": "noop_exists"})
                else:
                    if not acc_id:
                        errors.append(f"Database '{db_name}' could not resolve account '{acc_ref}'.")
                        continue
                    actions.append({"kind": "data_service", "name": db_name, "action": "create", "engine": engine})
                    if not dry_run and acc_id > 0:
                        conn.execute(
                            "INSERT INTO databases (account_id, name, username, status) VALUES (?, ?, ?, 'active')",
                            (acc_id, db_name, db_user),
                        )

            elif kind == "mailbox":
                address = str(attrs.get("address") or attrs.get("email") or name)
                acc_ref = str(attrs.get("account") or "")
                acc_id = known_accounts.get(acc_ref) or _resolve_account_id(conn, acc_ref)
                quota_mb = int(attrs.get("quota_mb", 1024))
                existing = conn.execute("SELECT id FROM mailboxes WHERE email = ?", (address,)).fetchone()
                if existing:
                    actions.append({"kind": "mailbox", "name": address, "action": "update", "quota_mb": quota_mb})
                    if not dry_run:
                        conn.execute("UPDATE mailboxes SET quota_mb=? WHERE id=?", (quota_mb, existing["id"]))
                else:
                    if not acc_id:
                        errors.append(f"Mailbox '{address}' could not resolve account '{acc_ref}'.")
                        continue
                    actions.append({"kind": "mailbox", "name": address, "action": "create", "quota_mb": quota_mb})
                    if not dry_run and acc_id > 0:
                        conn.execute(
                            "INSERT INTO mailboxes (account_id, email, quota_mb) VALUES (?, ?, ?)",
                            (acc_id, address, quota_mb),
                        )

            elif kind == "schedule":
                cmd = str(attrs.get("command") or "")
                cron_expr = str(attrs.get("cron") or "0 * * * *")
                acc_ref = str(attrs.get("account") or "")
                acc_id = known_accounts.get(acc_ref) or _resolve_account_id(conn, acc_ref)
                status = "enabled" if attrs.get("enabled", True) else "disabled"
                if not acc_id:
                    errors.append(f"Schedule '{name}' could not resolve account '{acc_ref}'.")
                    continue
                existing = conn.execute(
                    "SELECT id FROM cron_jobs WHERE account_id = ? AND command = ?",
                    (acc_id, cmd),
                ).fetchone()
                if existing:
                    actions.append({"kind": "schedule", "name": name, "action": "update", "cron": cron_expr})
                    if not dry_run:
                        conn.execute("UPDATE cron_jobs SET schedule=?, status=? WHERE id=?", (cron_expr, status, existing["id"]))
                else:
                    actions.append({"kind": "schedule", "name": name, "action": "create", "cron": cron_expr})
                    if not dry_run and acc_id > 0:
                        conn.execute(
                            "INSERT INTO cron_jobs (account_id, schedule, command, status) VALUES (?, ?, ?, ?)",
                            (acc_id, cron_expr, cmd, status),
                        )

        if not dry_run and not errors:
            conn.commit()
        elif not dry_run and errors:
            conn.rollback()
    except Exception as exc:
        if not dry_run:
            conn.rollback()
        errors.append(str(exc))

    return {
        "dry_run": dry_run,
        "applied": (not dry_run and not errors),
        "actions": actions,
        "errors": errors,
        "evaluation": evaluation,
    }
