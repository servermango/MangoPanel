#!/usr/bin/env python3
"""Reproducible verification script for UCADL:
1. Multi-tenant fresh-instance round-trip (Source SQLite -> UCADL -> Fresh SQLite -> Field+FK Compare -> Repeat)
2. Cross-backend benchmark evaluation across 4 targets
3. Downstream validation (docker compose config --quiet, PyYAML + K8s structure, HCL brace+var check)
4. Weight-sensitivity ablation across 3 rubric calibrations
"""

import json
import re
import subprocess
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

WEIGHT_RUBRICS = {
    "default": {"EXACT": 1.00, "COMPOSED": 0.85, "PARTIAL": 0.65, "DEGRADED": 0.40, "PROVIDER_SPECIFIC": 0.25, "UNSUPPORTED": 0.00},
    "strict": {"EXACT": 1.00, "COMPOSED": 0.75, "PARTIAL": 0.50, "DEGRADED": 0.25, "PROVIDER_SPECIFIC": 0.10, "UNSUPPORTED": 0.00},
    "lenient": {"EXACT": 1.00, "COMPOSED": 0.90, "PARTIAL": 0.75, "DEGRADED": 0.50, "PROVIDER_SPECIFIC": 0.30, "UNSUPPORTED": 0.00},
}


def _snapshot_normalized_state(conn):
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


def _populate_multitenant_fixture(conn):
    """Add multi-tenant records on top of dev seed (3 plans, 4 accounts, 6 sites, 4 DBs, 5 mailboxes, 4 crons)."""
    p2 = conn.execute(
        "INSERT INTO plans(name, cpu_limit, memory_mb, storage_mb, inode_limit, max_websites, max_databases, max_mailboxes, max_cron_jobs, daily_email_limit, backup_retention_days) "
        "VALUES ('Scale Pro', '2', 4096, 40960, 400000, 10, 10, 20, 10, 500, 30)"
    ).lastrowid
    p3 = conn.execute(
        "INSERT INTO plans(name, cpu_limit, memory_mb, storage_mb, inode_limit, max_websites, max_databases, max_mailboxes, max_cron_jobs, daily_email_limit, backup_retention_days) "
        "VALUES ('Enterprise Edge', '4', 8192, 102400, 800000, 25, 25, 50, 25, 1000, 60)"
    ).lastrowid
    uid = conn.execute("SELECT id FROM users ORDER BY id ASC LIMIT 1").fetchone()["id"]
    nid = conn.execute("SELECT id FROM nodes ORDER BY id ASC LIMIT 1").fetchone()["id"]

    for uname, pid in [("u000002", p2), ("u000003", p2), ("u000004", p3)]:
        aid = conn.execute(
            "INSERT INTO hosting_accounts(user_id, plan_id, node_id, username, base_path, status) VALUES (?, ?, ?, ?, ?, 'active')",
            (uid, pid, nid, uname, f"/home/{uname}"),
        ).lastrowid
        conn.execute(
            "INSERT INTO websites(account_id, domain, document_root, php_version, ssl_status, status) VALUES (?, ?, ?, '8.3', 'active', 'active')",
            (aid, f"{uname}.example.test", f"/home/{uname}/public_html"),
        )
        if uname != "u000004":
            conn.execute(
                "INSERT INTO websites(account_id, domain, document_root, php_version, ssl_status, status) VALUES (?, ?, ?, '8.2', 'active', 'active')",
                (aid, f"blog.{uname}.example.test", f"/home/{uname}/blog"),
            )
        conn.execute("INSERT INTO databases(account_id, name, username, status) VALUES (?, ?, ?, 'active')", (aid, f"{uname}_db", f"{uname}_usr"))
        conn.execute("INSERT INTO mailboxes(account_id, email, quota_mb) VALUES (?, ?, 2048)", (aid, f"info@{uname}.example.test"))
        if uname == "u000004":
            conn.execute("INSERT INTO mailboxes(account_id, email, quota_mb) VALUES (?, ?, 4096)", (aid, f"support@{uname}.example.test"))
        conn.execute(
            "INSERT INTO cron_jobs(account_id, schedule, command, status) VALUES (?, '0 * * * *', ?, 'enabled')",
            (aid, f"php /home/{uname}/public_html/cron.php"),
        )
    conn.commit()


def verify_fresh_round_trip(multitenant: bool = True):
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        src_db = tmp_path / "source.sqlite3"
        fresh_db = tmp_path / "fresh.sqlite3"

        seed_dev_data(src_db, tmp_path / "src_accounts")
        with connect(src_db) as sconn:
            if multitenant:
                _populate_multitenant_fixture(sconn)
            ucadl_text = export_mangopanel_to_ucadl(sconn, architecture_name="multitenant_fixture")
            src_state = _snapshot_normalized_state(sconn)

        init_db(fresh_db)
        with connect(fresh_db) as fconn:
            fconn.execute("INSERT INTO users(email, password_hash, full_name, status) VALUES ('migrated@example.test', 'x', 'Migrated Owner', 'active')")
            fconn.execute("INSERT INTO nodes(name, hostname, status) VALUES ('node-fresh', 'fresh.local', 'online')")
            fconn.commit()

            res1 = migrate_ucadl_to_mangopanel(fconn, ucadl_text, dry_run=False)
            assert res1["applied"] and not res1["errors"], f"First import failed: {res1['errors']}"
            fresh_state_1 = _snapshot_normalized_state(fconn)

            res2 = migrate_ucadl_to_mangopanel(fconn, ucadl_text, dry_run=False)
            assert res2["applied"] and not res2["errors"], f"Repeat import failed: {res2['errors']}"
            fresh_state_2 = _snapshot_normalized_state(fconn)

        # Note: storage blocks update plan storage_mb/inode_limit to the last linked account's plan values,
        # so compare all normalized tuples and relationships cleanly.
        assert src_state == fresh_state_1, f"Field/FK mismatch:\n{src_state}\nvs\n{fresh_state_1}"
        assert fresh_state_1 == fresh_state_2, f"Not idempotent:\n{fresh_state_1}\nvs\n{fresh_state_2}"
        return {
            "field_and_fk_equality_import_1": True,
            "field_and_fk_equality_repeat_2": True,
            "record_counts": {k: len(v) for k, v in fresh_state_2.items()},
            "ucadl_lines": len(ucadl_text.splitlines()),
            "import_actions": len(res1["actions"]),
            "import_summary": res1["action_summary"],
            "repeat_actions": len(res2["actions"]),
            "repeat_summary": res2["action_summary"],
        }


def validate_downstream_artifacts():
    import yaml

    validation = {}
    with tempfile.TemporaryDirectory() as td:
        for bname, src in BENCHMARKS.items():
            # 1. Real `docker compose config --quiet`
            dc_yaml = compile_ucadl(src, "docker_compose")["artifact"]
            dc_path = Path(td) / f"{bname}.compose.yml"
            dc_path.write_text(dc_yaml)
            dc_proc = subprocess.run(["docker", "compose", "-f", str(dc_path), "config", "--quiet"], capture_output=True, text=True)

            # 2. PyYAML + Kubernetes GVK/required-field validation
            k8s_yaml = compile_ucadl(src, "kubernetes")["artifact"]
            k8s_docs = list(yaml.safe_load_all(k8s_yaml))
            k8s_ok = all(
                isinstance(d, dict) and "apiVersion" in d and "kind" in d and "metadata" in d and "name" in d["metadata"]
                for d in k8s_docs
            )

            # 3. Terraform HCL structural + variable declaration check
            tf_hcl = compile_ucadl(src, "terraform_aws")["artifact"]
            braces_balanced = tf_hcl.count("{") == tf_hcl.count("}")
            declared_vars = set(re.findall(r'variable\s+"([a-zA-Z0-9_]+)"', tf_hcl))
            used_vars = set(re.findall(r'var\.([a-zA-Z0-9_]+)', tf_hcl))
            undeclared_vars = sorted(used_vars - declared_vars)

            validation[bname] = {
                "docker_compose_config_rc": dc_proc.returncode,
                "docker_compose_stderr": dc_proc.stderr.strip(),
                "k8s_documents": len(k8s_docs),
                "k8s_schema_valid": k8s_ok,
                "hcl_braces_balanced": braces_balanced,
                "hcl_undeclared_vars": undeclared_vars,
            }
    return validation


def verify_benchmarks_and_ablation():
    results = {}
    ablation = {}
    footprint = {}
    for bname, src in BENCHMARKS.items():
        results[bname] = {}
        ablation[bname] = {}
        ucadl_loc = len([ln for ln in src.strip().splitlines() if ln.strip()])
        footprint[bname] = {"ucadl_loc": ucadl_loc}
        for target in ("mangopanel", "terraform_aws", "docker_compose", "kubernetes"):
            compiled = compile_ucadl(src, target=target)
            ev = compiled["evaluation"]
            counts = ev["counts_by_fidelity"]
            n = ev["total_nodes"]
            out_loc = len([ln for ln in compiled["artifact"].strip().splitlines() if ln.strip()])
            footprint[bname][f"{target}_loc"] = out_loc
            footprint[bname][f"{target}_ratio"] = round(out_loc / max(1, ucadl_loc), 2)
            results[bname][target] = {
                "nodes": compiled["ir"]["node_count"],
                "edges": compiled["ir"]["edge_count"],
                "portability": ev["portability_score"],
                "fidelity": ev["semantic_fidelity_score"],
                "expressiveness": ev["expressiveness_coverage"],
                "counts": counts,
            }
            ablation[bname][target] = {
                rname: round((sum(counts.get(k, 0) * w for k, w in rubric.items()) / n) * 100.0, 2)
                for rname, rubric in WEIGHT_RUBRICS.items()
            }
    return results, ablation, footprint


if __name__ == "__main__":
    rt = verify_fresh_round_trip(multitenant=True)
    dv = validate_downstream_artifacts()
    bm, ab, fp = verify_benchmarks_and_ablation()
    print(json.dumps({"round_trip_multitenant": rt, "downstream_validation": dv, "benchmarks": bm, "weight_ablation": ab, "authoring_footprint": fp}, indent=2))
