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


def verify_fresh_round_trip():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        src_db = tmp_path / "source.sqlite3"
        fresh_db = tmp_path / "fresh.sqlite3"

        # 1. Seed sanitized source fixture
        seed_dev_data(src_db, tmp_path / "src_accounts")
        with connect(src_db) as sconn:
            ucadl_text = export_mangopanel_to_ucadl(sconn, architecture_name="sanitized_fixture")
            src_counts = {
                tbl: sconn.execute(f"SELECT COUNT(*) AS c FROM {tbl}").fetchone()["c"]
                for tbl in ("plans", "hosting_accounts", "websites", "databases", "mailboxes", "cron_jobs")
            }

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

            fresh_counts_1 = {
                tbl: fconn.execute(f"SELECT COUNT(*) AS c FROM {tbl}").fetchone()["c"]
                for tbl in ("plans", "hosting_accounts", "websites", "databases", "mailboxes", "cron_jobs")
            }

            # Second import (idempotence check)
            res2 = migrate_ucadl_to_mangopanel(fconn, ucadl_text, dry_run=False)
            assert res2["applied"] and not res2["errors"], f"Repeat import failed: {res2['errors']}"

            fresh_counts_2 = {
                tbl: fconn.execute(f"SELECT COUNT(*) AS c FROM {tbl}").fetchone()["c"]
                for tbl in ("plans", "hosting_accounts", "websites", "databases", "mailboxes", "cron_jobs")
            }

        assert src_counts == fresh_counts_1, f"Mismatch after import: {src_counts} != {fresh_counts_1}"
        assert fresh_counts_1 == fresh_counts_2, f"Not idempotent: {fresh_counts_1} != {fresh_counts_2}"
        return {
            "source_counts": src_counts,
            "fresh_counts_after_import": fresh_counts_1,
            "fresh_counts_after_repeat": fresh_counts_2,
            "import_actions": len(res1["actions"]),
            "repeat_actions": len(res2["actions"]),
            "idempotent": True,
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
