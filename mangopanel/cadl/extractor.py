"""Extract live MangoPanel infrastructure state into vendor-neutral UCADL source."""

import re
from typing import Any, Dict, List


def _ident(raw: str, fallback: str = "item") -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_]+", "_", str(raw or "")).strip("_").lower()
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"{fallback}_{cleaned}" if cleaned else fallback
    return cleaned


def _q(val: Any) -> str:
    s = str(val if val is not None else "")
    s = s.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{s}"'


def export_mangopanel_to_ucadl(conn, architecture_name: str = "mangopanel_live") -> str:
    """Read plans, accounts, storage quotas, sites, databases, mailboxes, DNS zones, and cron jobs into UCADL."""
    lines: List[str] = [
        f"# Exported from live MangoPanel control plane",
        f"architecture {_ident(architecture_name, 'mangopanel_live')} {{",
    ]

    plans = conn.execute("SELECT * FROM plans ORDER BY id ASC").fetchall()
    plan_id_to_ident: Dict[int, str] = {}
    for p in plans:
        p_ident = _ident(p["name"], f"plan_{p['id']}")
        plan_id_to_ident[p["id"]] = p_ident
        lines.extend([
            f"  plan {p_ident} {{",
            f"    name: {_q(p['name'])}",
            f"    cpu_limit: {_q(p['cpu_limit'])}",
            f"    service_cpu_limit: {_q(p['service_cpu_limit'])}",
            f"    total_cpu_limit: {_q(p['total_cpu_limit'])}",
            f"    memory_mb: {int(p['memory_mb'])}",
            f"    storage_mb: {int(p['storage_mb'])}",
            f"    inode_limit: {int(p['inode_limit'])}",
            f"    max_websites: {int(p['max_websites'])}",
            f"    max_subdomains: {int(p['max_subdomains'])}",
            f"    max_databases: {int(p['max_databases'])}",
            f"    max_mailboxes: {int(p['max_mailboxes'])}",
            f"    max_cron_jobs: {int(p['max_cron_jobs'])}",
            f"    daily_email_limit: {int(p['daily_email_limit'])}",
            f"    backup_retention_days: {int(p['backup_retention_days'])}",
            f"    backup_schedule: {_q(p['backup_schedule'])}",
            f"    bandwidth_limit_gb: {int(p['bandwidth_limit_gb'])}",
            f"    server_location: {_q(p['server_location'])}",
            "  }",
            "",
        ])

    accounts = conn.execute(
        """
        SELECT ha.*, p.storage_mb, p.inode_limit, p.backup_schedule, p.backup_retention_days
        FROM hosting_accounts ha
        JOIN plans p ON p.id = ha.plan_id
        ORDER BY ha.id ASC
        """
    ).fetchall()
    account_id_to_ident: Dict[int, str] = {}
    for acc in accounts:
        a_ident = _ident(acc["username"], f"account_{acc['id']}")
        account_id_to_ident[acc["id"]] = a_ident
        p_ident = plan_id_to_ident.get(acc["plan_id"], f"plan_{acc['plan_id']}")
        lines.extend([
            f"  account {a_ident} {{",
            f"    username: {_q(acc['username'])}",
            f"    plan: {p_ident}",
            f"    base_path: {_q(acc['base_path'])}",
            f"    status: {_q(acc['status'])}",
            f"    php_workers_mode: {_q(acc['php_workers_mode'])}",
            "  }",
            "",
            f"  storage {a_ident}_storage {{",
            f"    kind: filesystem",
            f"    account: {a_ident}",
            f"    capacity_mb: {int(acc['storage_mb'])}",
            f"    inodes: {int(acc['inode_limit'])}",
            f"    backup_schedule: {_q(acc['backup_schedule'])}",
            f"    retention_days: {int(acc['backup_retention_days'])}",
            "  }",
            "",
        ])

    websites = conn.execute("SELECT * FROM websites ORDER BY id ASC").fetchall()
    for site in websites:
        s_ident = _ident(site["domain"], f"site_{site['id']}")
        a_ident = account_id_to_ident.get(site["account_id"], f"account_{site['account_id']}")
        lines.extend([
            f"  site {s_ident} {{",
            f"    domain: {_q(site['domain'])}",
            f"    account: {a_ident}",
            f"    document_root: {_q(site['document_root'])}",
            f"    php_version: {_q(site['php_version'])}",
            f"    ssl_status: {_q(site['ssl_status'])}",
            f"    status: {_q(site['status'])}",
            "  }",
            "",
        ])

    databases = conn.execute("SELECT * FROM databases ORDER BY id ASC").fetchall()
    for db_row in databases:
        d_ident = _ident(db_row["name"], f"db_{db_row['id']}")
        a_ident = account_id_to_ident.get(db_row["account_id"], f"account_{db_row['account_id']}")
        lines.extend([
            f"  data_service {d_ident} {{",
            "    kind: relational_database",
            "    engine: \"mariadb\"",
            "    mode: container",
            f"    account: {a_ident}",
            f"    db_name: {_q(db_row['name'])}",
            f"    username: {_q(db_row['username'])}",
            "  }",
            "",
        ])

    mailboxes = conn.execute("SELECT * FROM mailboxes ORDER BY id ASC").fetchall()
    for mb in mailboxes:
        m_ident = _ident(mb["email"].replace("@", "_at_"), f"mail_{mb['id']}")
        a_ident = account_id_to_ident.get(mb["account_id"], f"account_{mb['account_id']}")
        lines.extend([
            f"  mailbox {m_ident} {{",
            f"    address: {_q(mb['email'])}",
            f"    account: {a_ident}",
            f"    quota_mb: {int(mb['quota_mb'])}",
            "  }",
            "",
        ])

    dns_zones = conn.execute("SELECT * FROM dns_zones ORDER BY id ASC").fetchall()
    for zone in dns_zones:
        z_ident = _ident(zone["zone_name"], f"zone_{zone['id']}")
        a_ident = account_id_to_ident.get(zone["account_id"], f"account_{zone['account_id']}")
        lines.extend([
            f"  dns_zone {z_ident} {{",
            f"    domain: {_q(zone['zone_name'])}",
            f"    account: {a_ident}",
            f"    provider: {_q(zone['provider'])}",
            "  }",
            "",
        ])

    cron_jobs = conn.execute("SELECT * FROM cron_jobs ORDER BY id ASC").fetchall()
    for cj in cron_jobs:
        c_ident = _ident(f"cron_{cj['id']}", f"cron_{cj['id']}")
        a_ident = account_id_to_ident.get(cj["account_id"], f"account_{cj['account_id']}")
        lines.extend([
            f"  schedule {c_ident} {{",
            f"    account: {a_ident}",
            f"    command: {_q(cj['command'])}",
            f"    cron: {_q(cj['schedule'])}",
            f"    enabled: {'true' if str(cj['status']) == 'enabled' else 'false'}",
            "  }",
            "",
        ])

    lines.append("}")
    return "\n".join(lines) + "\n"
