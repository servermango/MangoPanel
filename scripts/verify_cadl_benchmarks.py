#!/usr/bin/env python3
"""Reproducible verification script for UCADL:
1. Fresh-instance round-trip (Source SQLite -> UCADL -> Fresh SQLite -> Compare -> Repeat for idempotence)
2. Cross-backend benchmark evaluation across 4 targets
"""

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from mangopanel.cadl import compile_ucadl, export_mangopanel_to_ucadl, migrate_ucadl_to_mangopanel
from mangopanel.db import connect, init_db, seed_dev_data


BENCHMARKS = {
    "1_portable_web_app": """
deploy portable_web_app {
  requirement prod_slo { availability: "99.9%" max_latency_ms: 250 cost_class: balanced }
  network private_net { exposure: private }
  workload api { runtime: container image: "app:latest" capacity: { cpu: 2 memory_mb: 4096 } instances: 3 network: private_net }
  storage media { kind: object capacity_mb: 20480 public_read: false }
  data_service app_db { kind: relational_database engine: postgres mode: managed network: private_net }
  endpoint public_api { target: api protocol: https exposure: public }
}
""",
    "2_hosting_stack": """
architecture acme_hosting {
  requirement prod_slo { availability: "99.9%" max_latency_ms: 200 cost_class: balanced }
  plan business_cloud { name: "Business Cloud" cpu_limit: "2" memory_mb: 4096 storage_mb: 51200 inode_limit: 500000 max_websites: 10 }
  account acme_acct { username: "acme01" plan: business_cloud status: "active" }
  storage acme_disk { kind: filesystem account: acme_acct capacity_mb: 51200 inodes: 500000 }
  site acme_web { domain: "acme.example.com" account: acme_acct php_version: "8.3" ssl_status: "active" }
  data_service acme_db { kind: relational_database engine: mariadb account: acme_acct db_name: "acme_prod" }
  mailbox acme_mail { address: "admin@acme.example.com" account: acme_acct quota_mb: 2048 }
  schedule acme_cron { account: acme_acct command: "php /var/www/acme.example.com/public_html/cron.php" cron: "0 * * * *" enabled: true }
}
""",
    "3_static_dns_tls": """
architecture static_edge {
  storage web_assets { kind: object capacity_mb: 5120 public_read: true }
  site landing { domain: "static.example.com" document_root: "/var/www/static" status: "active" }
  dns_zone edge_dns { domain: "static.example.com" provider: "cloudflare" }
  endpoint https_edge { target: landing protocol: https exposure: public }
}
""",
}


def _snapshot_normalized_state(conn):
    """Extract normalized field values and foreign-key relationships for strict equality comparison."""
    plans = [
        (r["name"], r["cpu_limit"], r["memory_mb"], r["storage_mb"], r["inode_limit"], r["max_websites"])
        for r in conn.execute("SELECT name, cpu_limit, memory_mb, storage_mb, inode_limit, max_websites FROM plans ORDER BY name").fetchall()
    ]
    accounts = [
        (r["username"], r["plan_name"], r["status"], r["php_workers_mode"])
        for r in conn.execute(
            "SELECT ha.username, p.name AS plan_name, ha.status, ha.php_workers_mode FROM hosting_accounts ha JOIN plans p ON p.id = ha.plan_id ORDER BY ha.username"
        ).fetchall()
    ]
    websites = [
        (r["domain"], r["username"], r["php_version"], r["ssl_status"], r["status"])
        for r in conn.execute(
            "SELECT w.domain, ha.username, w.php_version, w.ssl_status, w.status FROM websites w JOIN hosting_accounts ha ON ha.id = w.account_id ORDER BY w.domain"
        ).fetchall()
    ]
    databases = [
        (r["name"], r["username"])
        for r in conn.execute(
            "SELECT d.name, ha.username FROM databases d JOIN hosting_accounts ha ON ha.id = d.account_id ORDER BY d.name"
        ).fetchall()
    ]
    mailboxes = [
        (r["email"], r["username"], r["quota_mb"])
        for r in conn.execute(
            "SELECT m.email, ha.username, m.quota_mb FROM mailboxes m JOIN hosting_accounts ha ON ha.id = m.account_id ORDER BY m.email"
        ).fetchall()
    ]
    cron_jobs = [
        (r["username"], r["schedule"], r["command"], r["status"])
        for r in conn.execute(
            "SELECT ha.username, c.schedule, c.command, c.status FROM cron_jobs c JOIN hosting_accounts ha ON ha.id = c.account_id ORDER BY c.command"
        ).fetchall()
    ]
    return {
        "plans": plans,
        "hosting_accounts": accounts,
        "websites": websites,
        "databases": databases,
        "mailboxes": mailboxes,
        "cron_jobs": cron_jobs,
    }


def verify_fresh_round_trip():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        src_db = tmp_path / "source.sqlite3"
        fresh_db = tmp_path / "fresh.sqlite3"

        # 1. Seed sanitized source fixture
        seed_dev_data(src_db, tmp_path / "src_accounts")
        with connect(src_db) as sconn:
            ucadl_text = export_mangopanel_to_ucadl(sconn, architecture_name="sanitized_fixture")
            src_state = _snapshot_normalized_state(sconn)

        # 2. Initialize brand-new empty DB (only base user + node required as FK roots)
        init_db(fresh_db)
        with connect(fresh_db) as fconn:
            fconn.execute(
                "INSERT INTO users(email, password_hash, full_name, status) VALUES ('migrated@example.test', 'x', 'Migrated Owner', 'active')"
            )
            fconn.execute(
                "INSERT INTO nodes(name, hostname, status) VALUES ('node-fresh', 'fresh.local', 'online')"
            )
            fconn.commit()

            # First import
            res1 = migrate_ucadl_to_mangopanel(fconn, ucadl_text, dry_run=False)
            assert res1["applied"] and not res1["errors"], f"First import failed: {res1['errors']}"
            fresh_state_1 = _snapshot_normalized_state(fconn)

            # Second import (idempotence check)
            res2 = migrate_ucadl_to_mangopanel(fconn, ucadl_text, dry_run=False)
            assert res2["applied"] and not res2["errors"], f"Repeat import failed: {res2['errors']}"
            fresh_state_2 = _snapshot_normalized_state(fconn)

        assert src_state == fresh_state_1, f"Field/FK mismatch after import:\n{src_state}\nvs\n{fresh_state_1}"
        assert fresh_state_1 == fresh_state_2, f"Not idempotent:\n{fresh_state_1}\nvs\n{fresh_state_2}"
        return {
            "field_and_fk_equality_import_1": True,
            "field_and_fk_equality_repeat_2": True,
            "record_counts": {k: len(v) for k, v in fresh_state_2.items()},
            "normalized_state": fresh_state_2,
            "import_actions": len(res1["actions"]),
            "repeat_actions": len(res2["actions"]),
        }


def verify_benchmarks():
    results = {}
    for bname, src in BENCHMARKS.items():
        results[bname] = {}
        for target in ("mangopanel", "terraform_aws", "docker_compose", "kubernetes"):
            compiled = compile_ucadl(src, target=target)
            ev = compiled["evaluation"]
            results[bname][target] = {
                "nodes": compiled["ir"]["node_count"],
                "edges": compiled["ir"]["edge_count"],
                "portability": ev["portability_score"],
                "fidelity": ev["semantic_fidelity_score"],
                "expressiveness": ev["expressiveness_coverage"],
                "counts": ev["counts_by_fidelity"],
            }
    return results


if __name__ == "__main__":
    rt = verify_fresh_round_trip()
    bm = verify_benchmarks()
    print(json.dumps({"round_trip": rt, "benchmarks": bm}, indent=2))
