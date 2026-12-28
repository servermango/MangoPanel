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
    dns_zones = [
        (r["zone_name"], r["username"], r["provider"])
        for r in conn.execute(
            "SELECT z.zone_name, ha.username, z.provider FROM dns_zones z JOIN hosting_accounts ha ON ha.id = z.account_id ORDER BY z.zone_name"
        ).fetchall()
    ]
    return {
        "plans": plans,
        "hosting_accounts": accounts,
        "websites": websites,
        "databases": databases,
        "mailboxes": mailboxes,
        "cron_jobs": cron_jobs,
        "dns_zones": dns_zones,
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

            # 2. PyYAML + Kubernetes GVK, SecretRef, Service->Workload selector, & Ingress->Service check
            k8s_yaml = compile_ucadl(src, "kubernetes")["artifact"]
            k8s_docs = [d for d in yaml.safe_load_all(k8s_yaml) if isinstance(d, dict)]
            secrets = {d["metadata"]["name"] for d in k8s_docs if d.get("kind") == "Secret"}
            services = {d["metadata"]["name"]: d for d in k8s_docs if d.get("kind") == "Service"}
            workload_labels = set()
            secret_refs_ok = True
            for d in k8s_docs:
                if d.get("kind") in {"Deployment", "StatefulSet"}:
                    lbl = d.get("spec", {}).get("template", {}).get("metadata", {}).get("labels", {}).get("app")
                    if lbl:
                        workload_labels.add(lbl)
                    for c in d.get("spec", {}).get("template", {}).get("spec", {}).get("containers", []):
                        for env in c.get("env", []):
                            sref = env.get("valueFrom", {}).get("secretKeyRef", {}).get("name")
                            if sref and sref not in secrets:
                                secret_refs_ok = False
            svc_selectors_ok = all(s.get("spec", {}).get("selector", {}).get("app") in workload_labels for s in services.values())
            ingress_ok = True
            for d in k8s_docs:
                if d.get("kind") == "Ingress":
                    for tls_entry in d.get("spec", {}).get("tls", []):
                        if tls_entry.get("secretName") not in secrets:
                            ingress_ok = False
                    for rule in d.get("spec", {}).get("rules", []):
                        for p in rule.get("http", {}).get("paths", []):
                            sname = p.get("backend", {}).get("service", {}).get("name")
                            if sname and sname not in services:
                                ingress_ok = False
            has_quota = any(d.get("kind") == "ResourceQuota" for d in k8s_docs)
            has_limit_range = any(d.get("kind") == "LimitRange" for d in k8s_docs)
            containers_have_limits = True
            for d in k8s_docs:
                if d.get("kind") in {"Deployment", "StatefulSet"}:
                    for c in d.get("spec", {}).get("template", {}).get("spec", {}).get("containers", []):
                        lims = c.get("resources", {}).get("limits", {})
                        if "cpu" not in lims or "memory" not in lims:
                            containers_have_limits = False
            k8s_quota_admission_ok = (not has_quota) or (has_limit_range and containers_have_limits)

            k8s_ok = bool(k8s_docs) and all(
                "apiVersion" in d and "kind" in d and "metadata" in d and "name" in d["metadata"] for d in k8s_docs
            ) and secret_refs_ok and svc_selectors_ok and ingress_ok and k8s_quota_admission_ok

            # 3. Terraform HCL grammar/attribute validation (no multi-assignment single-line blocks,
            #    hyphenated RDS identifiers, real subnets + IGW/route table, EFS mounted + TCP 2049)
            tf_hcl = compile_ucadl(src, "terraform_aws")["artifact"]
            braces_balanced = tf_hcl.count("{") == tf_hcl.count("}")
            declared_vars = set(re.findall(r'variable\s+"([a-zA-Z0-9_]+)"', tf_hcl))
            used_vars = set(re.findall(r'var\.([a-zA-Z0-9_]+)', tf_hcl))
            undeclared_vars = sorted(used_vars - declared_vars)
            single_line_semicolon_blocks = [
                ln.strip() for ln in tf_hcl.splitlines()
                if "{" in ln and "}" in ln and ";" in ln and "=" in ln and not ln.strip().startswith("#")
            ]
            rds_ids = re.findall(r'identifier\s*=\s*"([^"]+)"', tf_hcl)
            rds_ids_valid = all(bool(re.match(r"^[a-z][a-z0-9-]*$", rid)) for rid in rds_ids)
            has_dummy_subnets = "subnet-00000000" in tf_hcl
            efs_mounted_ok = ("aws_efs_file_system" not in tf_hcl) or (
                "efs_volume_configuration" in tf_hcl and "mountPoints" in tf_hcl and "from_port       = 2049" in tf_hcl
            )
            igw_route_ok = ("assign_public_ip = true" not in tf_hcl) or (
                "aws_internet_gateway" in tf_hcl and "aws_route_table" in tf_hcl and "0.0.0.0/0" in tf_hcl
            )

            validation[bname] = {
                "docker_compose_config_rc": dc_proc.returncode,
                "docker_compose_stderr": dc_proc.stderr.strip(),
                "k8s_documents": len(k8s_docs),
                "k8s_schema_valid": k8s_ok,
                "k8s_secret_refs_resolved": secret_refs_ok,
                "k8s_service_selectors_resolved": svc_selectors_ok,
                "k8s_ingress_resolved": ingress_ok,
                "k8s_quota_admission_ok": k8s_quota_admission_ok,
                "hcl_braces_balanced": braces_balanced,
                "hcl_undeclared_vars": undeclared_vars,
                "hcl_semicolon_block_violations": len(single_line_semicolon_blocks),
                "hcl_rds_identifiers_valid": rds_ids_valid,
                "hcl_dummy_subnets": has_dummy_subnets,
                "hcl_efs_mounted_and_2049_open": efs_mounted_ok,
                "hcl_igw_and_default_route": igw_route_ok,
            }
    return validation


def verify_two_target_behaviour():
    """Compare materialized stack contracts across MangoPanel runtime generation vs standalone Docker Compose
    and Kubernetes manifests for `2_hosting_stack`, pairing observable checks with RQ5 constraint predictions."""
    import yaml
    from mangopanel.stack import account_paths, build_account_runtime, ensure_account_layout, render_compose

    src = BENCHMARKS["2_hosting_stack"]
    with tempfile.TemporaryDirectory() as td:
        tmp_path = Path(td)
        db_path = tmp_path / "mp.sqlite3"
        acc_dir = tmp_path / "accounts"
        seed_dev_data(db_path, acc_dir)
        acct_base = acc_dir / "acme01"
        src_local = src.replace('plan: business_cloud status: "active"', f'plan: business_cloud base_path: "{acct_base}" status: "active"')

        with connect(db_path) as conn:
            mig = migrate_ucadl_to_mangopanel(conn, src_local, dry_run=False)
            assert mig["applied"] and not mig["errors"], mig["errors"]
            conn.execute("UPDATE websites SET document_root=? WHERE domain='acme.example.com'", (str(acct_base / "domains/acme.example.com/public_html"),))
            conn.commit()
            acc_row = dict(conn.execute("SELECT * FROM hosting_accounts WHERE username = 'acme01'").fetchone())
            plan_row = dict(conn.execute("SELECT * FROM plans WHERE id = ?", (acc_row["plan_id"],)).fetchone())
            node_row = dict(conn.execute("SELECT * FROM nodes WHERE id = ?", (acc_row["node_id"],)).fetchone())
            sites = [dict(r) for r in conn.execute("SELECT * FROM websites WHERE account_id = ?", (acc_row["id"],)).fetchall()]
            mailboxes = [dict(r) for r in conn.execute("SELECT * FROM mailboxes WHERE account_id = ?", (acc_row["id"],)).fetchall()]

            runtime = build_account_runtime(acc_row)
            ensure_account_layout(acc_row, plan_row, node_row, sites, runtime=runtime, mailboxes=mailboxes)
            paths = account_paths(acc_row)
            mp_compose_yaml = render_compose(acc_row, plan_row, sites, runtime)
            mp_compose_path = paths["compose"]
            mp_compose_path.write_text(mp_compose_yaml, encoding="utf-8")
            mp_dc = subprocess.run(["docker", "compose", "-f", str(mp_compose_path), "config", "--quiet"], capture_output=True, text=True)
            mp_compose_doc = yaml.safe_load(mp_compose_yaml)
            vhconf_exists = (paths["stack"] / "vhosts" / "acme.example.com" / "vhconf.conf").exists()
            quota_json = json.loads((paths["stack"] / "quota.json").read_text())

        with connect(db_path) as conn2:
            persisted_site = conn2.execute("SELECT domain, ssl_status, php_version FROM websites WHERE domain='acme.example.com'").fetchone()
            persisted_db = conn2.execute("SELECT name FROM databases WHERE name='acme_prod'").fetchone()

        dc_res = compile_ucadl(src, "docker_compose")
        dc_path = tmp_path / "standalone.compose.yml"
        dc_path.write_text(dc_res["artifact"])
        dc_proc = subprocess.run(["docker", "compose", "-f", str(dc_path), "config", "--quiet"], capture_output=True, text=True)
        dc_doc = yaml.safe_load(dc_res["artifact"])

        k8s_res = compile_ucadl(src, "kubernetes")
        k8s_docs = [d for d in yaml.safe_load_all(k8s_res["artifact"]) if isinstance(d, dict)]
        mp_eval = compile_ucadl(src, "mangopanel")["evaluation"]

        return {
            "target_1_mangopanel": {
                "sqlite_persisted_after_reopen": bool(persisted_site and persisted_db and persisted_site["ssl_status"] == "active"),
                "ols_vhost_rendered": vhconf_exists,
                "quota_storage_mb": quota_json["storage_mb"],
                "stack_compose_valid": mp_dc.returncode == 0,
                "stack_services": sorted(mp_compose_doc.get("services", {}).keys()),
                "constraint_statuses": {c["constraint"]: c["status"] for c in mp_eval["constraint_checks"]},
            },
            "target_2_docker_compose": {
                "compose_valid": dc_proc.returncode == 0,
                "web_domain_env": dc_doc["services"]["acme_web"]["environment"]["SITE_DOMAIN"],
                "web_volume_mounted": any("/var/www/acme.example.com/public_html" in str(v) for v in dc_doc["services"]["acme_web"].get("volumes", [])),
                "db_name_env": dc_doc["services"]["acme_db"]["environment"]["MARIADB_DATABASE"],
                "constraint_statuses": {c["constraint"]: c["status"] for c in dc_res["evaluation"]["constraint_checks"]},
            },
            "target_3_kubernetes_contracts": {
                "kinds": [d.get("kind") for d in k8s_docs],
                "has_tls_ingress": any(d.get("kind") == "Ingress" and "tls" in d.get("spec", {}) for d in k8s_docs),
                "has_db_secret": any(d.get("kind") == "Secret" and d["metadata"]["name"] == "acme-db-secret" for d in k8s_docs),
                "constraint_statuses": {c["constraint"]: c["status"] for c in k8s_res["evaluation"]["constraint_checks"]},
            },
        }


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
                "constraint_checks": ev["constraint_checks"],
            }
            ablation[bname][target] = {
                rname: round((sum(counts.get(k, 0) * w for k, w in rubric.items()) / n) * 100.0, 2)
                for rname, rubric in WEIGHT_RUBRICS.items()
            }
    return results, ablation, footprint


if __name__ == "__main__":
    rt = verify_fresh_round_trip(multitenant=True)
    dv = validate_downstream_artifacts()
    tt = verify_two_target_behaviour()
    bm, ab, fp = verify_benchmarks_and_ablation()
    print(json.dumps({
        "round_trip_multitenant": rt,
        "downstream_validation": dv,
        "two_target_behaviour": tt,
        "benchmarks": bm,
        "weight_ablation": ab,
        "authoring_footprint": fp,
    }, indent=2))
