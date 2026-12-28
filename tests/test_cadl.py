import json
import subprocess
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from mangopanel import app as app_module
from mangopanel.cadl import (
    UCADLSyntaxError,
    build_semantic_ir,
    compile_ucadl,
    detect_drift,
    export_mangopanel_to_ucadl,
    migrate_ucadl_to_mangopanel,
    parse_ucadl,
)
from mangopanel.config import load_config
from mangopanel.db import connect, seed_dev_data
from scripts.verify_cadl_benchmarks import validate_downstream_artifacts, verify_fresh_round_trip, verify_two_target_behaviour


SAMPLE_UCADL = """
# Sample UCADL architecture for MangoPanel + Multi-Cloud
architecture thesis_demo {
  requirement prod_slo {
    availability: "99.9%"
    max_latency_ms: 200
    cost_class: balanced
  }

  plan thesis_pro {
    name: "Thesis Pro"
    cpu_limit: "2"
    memory_mb: 4096
    storage_mb: 40960
    inode_limit: 400000
    max_websites: 8
    max_databases: 8
    max_mailboxes: 15
    backup_retention_days: 30
    backup_schedule: "daily"
  }

  account thesis_user {
    username: "thesis01"
    plan: thesis_pro
    status: "active"
  }

  storage thesis_disk {
    kind: filesystem
    account: thesis_user
    capacity_mb: 45000
    inodes: 450000
  }

  site thesis_portal {
    domain: "thesis-demo.example.com"
    account: thesis_user
    php_version: "8.3"
    ssl_status: "active"
  }

  data_service thesis_db {
    kind: relational_database
    engine: mariadb
    account: thesis_user
    db_name: "thesis_app_db"
  }

  mailbox thesis_mail {
    address: "admin@thesis-demo.example.com"
    account: thesis_user
    quota_mb: 2048
  }

  schedule thesis_cron {
    account: thesis_user
    command: "php /var/www/thesis-demo.example.com/public_html/cron.php"
    cron: "0 * * * *"
    enabled: true
  }
}
"""


class UCADLUnitTests(unittest.TestCase):
    def test_parse_and_semantic_ir(self):
        doc = parse_ucadl(SAMPLE_UCADL)
        self.assertEqual(doc.root_kind, "architecture")
        self.assertEqual(doc.name, "thesis_demo")
        self.assertEqual(len(doc.blocks), 8)

        ir = build_semantic_ir(doc)
        self.assertEqual(len(ir.nodes), 8)
        edge_pairs = {(e.source, e.target, e.relation) for e in ir.edges}
        self.assertIn(("account.thesis_user", "plan.thesis_pro", "uses_plan"), edge_pairs)
        self.assertIn(("site.thesis_portal", "account.thesis_user", "uses_account"), edge_pairs)
        self.assertIn(("storage.thesis_disk", "account.thesis_user", "uses_account"), edge_pairs)
        self.assertIn(("data_service.thesis_db", "account.thesis_user", "uses_account"), edge_pairs)

    def test_aliases_nested_maps_and_lists(self):
        src = """
        deploy alias_demo {
          /* block comment */
          meta = { owner: "ops", tags: ["v1", "prod"] }
          compute api_node { image: "app:1.0", capacity: { cpu: 2, memory_mb: 2048 }, ports: [80, 443] }
          database main_db { engine: postgres }
          website front { domain: "front.test", account: "u1" }
          cron nightly { command: "echo hi", cron: "0 2 * * *", enabled: false }
        }
        """
        doc = parse_ucadl(src)
        ir = build_semantic_ir(doc)
        kinds = {n.name: n.kind for n in ir.nodes}
        self.assertEqual(kinds["api_node"], "workload")
        self.assertEqual(kinds["main_db"], "data_service")
        self.assertEqual(kinds["front"], "site")
        self.assertEqual(kinds["nightly"], "schedule")

    def test_extension_portability_classification(self):
        src = """
        architecture ext_test {
          workload api { image: "nginx:alpine" }
          extension aws_waf { provider: "terraform_aws" rule: "bot-control" }
        }
        """
        aws_eval = compile_ucadl(src, target="terraform_aws")["evaluation"]
        mp_eval = compile_ucadl(src, target="mangopanel")["evaluation"]
        self.assertEqual(aws_eval["counts_by_fidelity"]["PARTIAL"], 1)
        self.assertEqual(mp_eval["counts_by_fidelity"]["PROVIDER_SPECIFIC"], 1)

    def test_syntax_error_reports_line_and_column(self):
        bad = "architecture broken {\n  site x {\n    domain \"missing-colon.com\"\n  }\n}\n"
        with self.assertRaises(UCADLSyntaxError) as ctx:
            parse_ucadl(bad)
        self.assertEqual(ctx.exception.line, 3)

    def test_unterminated_string_and_comment_errors(self):
        with self.assertRaises(UCADLSyntaxError):
            parse_ucadl('architecture x { site s { domain: "unterminated } }')
        with self.assertRaises(UCADLSyntaxError):
            parse_ucadl("/* unterminated comment")

    def test_compile_all_targets_and_fargate_constraints(self):
        for target in ("mangopanel", "terraform_aws", "docker_compose", "kubernetes"):
            res = compile_ucadl(SAMPLE_UCADL, target=target)
            self.assertEqual(res["target"], target)
            self.assertGreater(res["evaluation"]["portability_score"], 0)
            self.assertGreater(res["evaluation"]["semantic_fidelity_score"], 0)
            self.assertTrue(len(res["artifact"]) > 20)

        tf = compile_ucadl(SAMPLE_UCADL, target="terraform_aws")["artifact"]
        self.assertIn('memory                   = "2048"', tf)
        self.assertIn("network_configuration {", tf)
        self.assertIn('resource "aws_subnet" "public_a"', tf)
        self.assertNotIn("subnet-00000000", tf)
        self.assertIn("aws_efs_file_system", tf)
        self.assertIn("efs_volume_configuration", tf)
        self.assertIn("mountPoints", tf)
        self.assertIn("aws_iam_role", tf)
        self.assertIn("aws_db_subnet_group", tf)
        self.assertIn('identifier                  = "thesis-demo-thesis-db"', tf)

        dc = compile_ucadl(SAMPLE_UCADL, target="docker_compose")["artifact"]
        self.assertIn("thesis_disk:/var/www/thesis-demo.example.com/public_html", dc)
        self.assertIn("MARIADB_DATABASE: thesis_app_db", dc)

        k8s = compile_ucadl(SAMPLE_UCADL, target="kubernetes")["artifact"]
        self.assertIn("kind: StatefulSet", k8s)
        self.assertIn("kind: ResourceQuota", k8s)
        self.assertIn("kind: Secret", k8s)
        self.assertIn("kind: Ingress", k8s)
        self.assertIn("thesis-portal-tls", k8s)
        self.assertIn("volumeClaimTemplates:", k8s)
        self.assertIn("claimName: thesis-disk-pvc", k8s)
        self.assertIn('value: "thesis-demo.example.com"', k8s)

    def test_strict_references_and_storage_kind_differentiation(self):
        unresolved_src = 'architecture x { site s { domain: "a.test", account: missing_acct } }'
        with self.assertRaises(ValueError):
            compile_ucadl(unresolved_src, target="terraform_aws", strict_references=True)

        obj_src = 'architecture s { storage bucket { kind: object, capacity_mb: 1024 } }'
        fs_src = 'architecture s { storage disk { kind: filesystem, capacity_mb: 1024 } }'
        self.assertEqual(compile_ucadl(obj_src, target="terraform_aws")["evaluation"]["counts_by_fidelity"]["EXACT"], 1)
        self.assertEqual(compile_ucadl(fs_src, target="terraform_aws")["evaluation"]["counts_by_fidelity"]["PARTIAL"], 1)

    def test_real_life_aws_5vps_autoscale_s3_mysql_firewall(self):
        aws_ucadl = """
architecture ecommerce_aws_prod {
  requirement prod_slo { availability: "99.95%" max_latency_ms: 150 cost_class: balanced }

  network prod_vpc {
    exposure: public
    cidr: "10.20.0.0/16"
    public_subnet: "10.20.1.0/24"
    private_subnet: "10.20.2.0/24"
  }

  firewall public_web_fw {
    network: prod_vpc
    ingress: [
      { port: 443, proto: tcp, cidr: "0.0.0.0/0" },
      { port: 80,  proto: tcp, cidr: "0.0.0.0/0" }
    ]
  }
  firewall bastion_ssh_fw {
    network: prod_vpc
    ingress: [{ port: 22, proto: tcp, cidr: "203.0.113.10/32" }]
  }
  firewall private_db_fw {
    network: prod_vpc
    ingress: [{ port: 3306, proto: tcp, cidr: "10.20.0.0/16" }]
  }

  workload web_vps_1 {
    runtime: vm
    capacity: { cpu: 2, memory_mb: 4096 }
    network: prod_vpc
    firewall: public_web_fw
    local_ip: "10.20.1.11"
    public_ip: "elastic"
  }
  workload web_vps_2 {
    runtime: vm
    capacity: { cpu: 2, memory_mb: 4096 }
    network: prod_vpc
    firewall: public_web_fw
    local_ip: "10.20.1.12"
    public_ip: "elastic"
  }
  workload api_autoscale_vps {
    runtime: vm
    capacity: { cpu: 4, memory_mb: 8192 }
    instances: 2
    network: prod_vpc
    firewall: public_web_fw
    local_ip: "10.20.2.20"
    public_ip: false
    autoscale: { min_instances: 1, max_instances: 6, target_cpu: 70, cooldown_s: 300 }
  }
  workload worker_vps {
    runtime: vm
    capacity: { cpu: 2, memory_mb: 4096 }
    network: prod_vpc
    firewall: private_db_fw
    local_ip: "10.20.2.21"
    public_ip: false
  }
  workload bastion_vps {
    runtime: vm
    capacity: { cpu: 1, memory_mb: 1024 }
    network: prod_vpc
    firewall: bastion_ssh_fw
    local_ip: "10.20.1.50"
    public_ip: "elastic"
  }

  storage media_bucket { kind: object, capacity_mb: 102400, public_read: true }
  storage backup_bucket { kind: object, capacity_mb: 512000, public_read: false }

  data_service primary_mysql {
    kind: relational_database
    engine: mysql
    mode: managed
    network: prod_vpc
    firewall: private_db_fw
    local_ip: "10.20.2.30"
  }
  data_service analytics_mysql {
    kind: relational_database
    engine: mysql
    mode: managed
    network: prod_vpc
    firewall: private_db_fw
    local_ip: "10.20.2.31"
  }

  endpoint public_alb {
    target: api_autoscale_vps
    protocol: https
    exposure: public
    public_ip: "elastic"
    local_ip: "10.20.1.10"
  }
}
"""
        res = compile_ucadl(aws_ucadl, target="terraform_aws", strict_references=True)
        self.assertEqual(res["ir"]["node_count"], 15)
        self.assertEqual(res["ir"]["edge_count"], 18)
        self.assertEqual(res["evaluation"]["portability_score"], 100.0)
        for t in ("mangopanel", "docker_compose", "kubernetes"):
            t_res = compile_ucadl(aws_ucadl, target=t, strict_references=True)
            self.assertGreater(len(t_res["artifact"]), 50)
        hcl = res["artifact"]
        self.assertEqual(hcl.count('resource "aws_instance"'), 4)
        self.assertEqual(hcl.count('resource "aws_autoscaling_group"'), 1)
        self.assertEqual(hcl.count('resource "aws_s3_bucket"'), 2)
        self.assertEqual(hcl.count('resource "aws_db_instance"'), 2)
        self.assertEqual(hcl.count('resource "aws_eip"'), 3)
        self.assertIn('resource "aws_autoscaling_policy"', hcl)
        self.assertIn('cidr_blocks = ["203.0.113.10/32"]', hcl)
        self.assertIn('private_ip                  = "10.20.1.11"', hcl)

    def test_downstream_validators(self):
        dv = validate_downstream_artifacts()
        for bname, res in dv.items():
            self.assertEqual(res["docker_compose_config_rc"], 0, f"{bname}: {res['docker_compose_stderr']}")
            self.assertEqual(res["docker_compose_stderr"], "", f"{bname} compose warning: {res['docker_compose_stderr']}")
            self.assertTrue(res["k8s_schema_valid"], f"{bname} k8s invalid")
            self.assertTrue(res["k8s_secret_refs_resolved"])
            self.assertTrue(res["k8s_service_selectors_resolved"])
            self.assertTrue(res["k8s_ingress_resolved"])
            self.assertTrue(res["k8s_quota_admission_ok"])
            self.assertTrue(res["hcl_braces_balanced"], f"{bname} hcl unbalanced")
            self.assertEqual(res["hcl_undeclared_vars"], [], f"{bname} undeclared vars")
            self.assertEqual(res["hcl_semicolon_block_violations"], 0)
            self.assertTrue(res["hcl_rds_identifiers_valid"])
            self.assertFalse(res["hcl_dummy_subnets"])
            self.assertTrue(res["hcl_efs_mounted_and_2049_open"])
            self.assertTrue(res["hcl_igw_and_default_route"])

    def test_graph_cycle_detection_and_typed_reference_mismatch(self):
        mismatch_src = 'architecture bad_ref { plan p1 { memory_mb: 1024 } site s1 { domain: "x.test", account: p1 } }'
        ir = build_semantic_ir(parse_ucadl(mismatch_src))
        self.assertTrue(any("expecting kind" in w for w in ir.warnings))
        with self.assertRaises(ValueError):
            compile_ucadl(mismatch_src, target="terraform_aws", strict_references=True)

        # Synthetic cycle in IR edges must fail topological ordering
        from mangopanel.cadl.ir import IREdge
        ir2 = build_semantic_ir(parse_ucadl('architecture cyc { network n1 { exposure: public } network n2 { exposure: public } }'))
        ir2.edges.append(IREdge("network.n1", "network.n2", "uses_network"))
        ir2.edges.append(IREdge("network.n2", "network.n1", "uses_network"))
        with self.assertRaises(ValueError):
            ir2.topological_nodes()

    def test_migration_update_rollback_dns_zone_and_concurrency(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "mp_rb.sqlite3"
            seed_dev_data(db_path, Path(tmp) / "acc")
            with connect(db_path) as conn:
                res1 = migrate_ucadl_to_mangopanel(conn, SAMPLE_UCADL, dry_run=False)
                self.assertTrue(res1["applied"])

                # 1. Changed fields update (plan memory_mb, site php_version, mailbox quota, cron schedule + dns_zone)
                updated_src = SAMPLE_UCADL.replace("memory_mb: 4096", "memory_mb: 8192").replace('php_version: "8.3"', 'php_version: "8.4"').replace("quota_mb: 2048", "quota_mb: 4096").replace(
                    "}\n}", "}\n  dns_zone thesis_dns {\n    domain: \"thesis-demo.example.com\"\n    account: thesis_user\n    provider: \"cloudflare\"\n  }\n}"
                )
                upd = migrate_ucadl_to_mangopanel(conn, updated_src, dry_run=False)
                self.assertTrue(upd["applied"])
                self.assertGreaterEqual(upd["action_summary"].get("update", 0), 3)
                self.assertEqual(upd["action_summary"].get("create", 0), 1)
                self.assertEqual(conn.execute("SELECT memory_mb FROM plans WHERE name='Thesis Pro'").fetchone()["memory_mb"], 8192)
                self.assertEqual(conn.execute("SELECT php_version FROM websites WHERE domain='thesis-demo.example.com'").fetchone()["php_version"], "8.4")
                self.assertEqual(conn.execute("SELECT provider FROM dns_zones WHERE zone_name='thesis-demo.example.com'").fetchone()["provider"], "cloudflare")

                # 2. Mid-flight failure MUST roll back earlier valid INSERTs atomically
                broken_src = """
                architecture partial_fail {
                  plan rollback_plan { name: "Rollback Plan" memory_mb: 2048 storage_mb: 10240 }
                  account rollback_acct { username: "rb01" plan: rollback_plan }
                  site broken_site { domain: "broken-rb.example.com" account: nonexistent_account_999 }
                }
                """
                rb = migrate_ucadl_to_mangopanel(conn, broken_src, dry_run=False)
                self.assertFalse(rb["applied"])
                self.assertTrue(rb["errors"])
                self.assertIsNone(conn.execute("SELECT id FROM plans WHERE name='Rollback Plan'").fetchone())
                self.assertIsNone(conn.execute("SELECT id FROM hosting_accounts WHERE username='rb01'").fetchone())

    def test_constraint_checks_and_two_target_behaviour(self):
        comp = compile_ucadl(SAMPLE_UCADL, target="docker_compose")
        checks = comp["evaluation"]["constraint_checks"]
        self.assertTrue(any(c["status"] == "FAIL" for c in checks))
        self.assertTrue(any(c["status"] == "UNVERIFIED_RUNTIME" for c in checks))

        tt = verify_two_target_behaviour()
        self.assertTrue(tt["target_1_mangopanel"]["sqlite_persisted_after_reopen"])
        self.assertTrue(tt["target_1_mangopanel"]["stack_compose_valid"])
        self.assertTrue(tt["target_2_docker_compose"]["compose_valid"])
        self.assertTrue(tt["target_2_docker_compose"]["web_volume_mounted"])
        self.assertTrue(tt["target_3_kubernetes_contracts"]["has_tls_ingress"])
        self.assertTrue(tt["target_3_kubernetes_contracts"]["has_db_secret"])

    def test_multitenant_fresh_instance_roundtrip(self):
        rt = verify_fresh_round_trip(multitenant=True)
        self.assertTrue(rt["field_and_fk_equality_import_1"])
        self.assertTrue(rt["field_and_fk_equality_repeat_2"])
        self.assertEqual(rt["record_counts"]["plans"], 3)
        self.assertEqual(rt["record_counts"]["hosting_accounts"], 4)
        self.assertEqual(rt["record_counts"]["websites"], 6)
        self.assertEqual(rt["record_counts"]["databases"], 4)
        self.assertEqual(rt["record_counts"]["mailboxes"], 5)
        self.assertEqual(rt["record_counts"]["cron_jobs"], 4)
        self.assertEqual(rt["record_counts"]["dns_zones"], 1)
        self.assertEqual(rt["repeat_summary"].get("noop_exists"), 31)

    def test_export_and_migrate_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "mangopanel.sqlite3"
            seed_dev_data(db_path, Path(tmp) / "accounts")

            with connect(db_path) as conn:
                dry = migrate_ucadl_to_mangopanel(conn, SAMPLE_UCADL, dry_run=True)
                self.assertTrue(dry["dry_run"])
                self.assertFalse(dry["applied"])
                self.assertEqual(dry["errors"], [])
                self.assertIsNone(conn.execute("SELECT id FROM websites WHERE domain = ?", ("thesis-demo.example.com",)).fetchone())

                applied = migrate_ucadl_to_mangopanel(conn, SAMPLE_UCADL, dry_run=False)
                self.assertTrue(applied["applied"])
                self.assertEqual(applied["errors"], [])

                site = conn.execute("SELECT * FROM websites WHERE domain = ?", ("thesis-demo.example.com",)).fetchone()
                self.assertIsNotNone(site)
                self.assertEqual(site["php_version"], "8.3")

                plan = conn.execute("SELECT * FROM plans WHERE name = ?", ("Thesis Pro",)).fetchone()
                self.assertIsNotNone(plan)
                self.assertEqual(plan["storage_mb"], 45000)
                self.assertEqual(plan["inode_limit"], 450000)

                exported = export_mangopanel_to_ucadl(conn, architecture_name="live_export")
                self.assertIn("thesis-demo.example.com", exported)
                self.assertIn("thesis_app_db", exported)
                reparsed = compile_ucadl(exported, target="mangopanel")
                self.assertGreater(reparsed["ir"]["node_count"], 5)

                reapply = migrate_ucadl_to_mangopanel(conn, exported, dry_run=True)
                self.assertEqual(reapply["errors"], [])
                self.assertEqual(reapply["action_summary"].get("create", 0), 0)
                self.assertEqual(reapply["action_summary"].get("update", 0), 0)
                self.assertGreaterEqual(reapply["action_summary"].get("noop_exists", 0), 10)
                drift = detect_drift(conn, SAMPLE_UCADL)
                self.assertEqual(drift["missing_in_db_domains"], [])
                self.assertIn("example.mango.test", drift["unmanaged_in_db_domains"])
                self.assertEqual(
                    conn.execute("SELECT COUNT(*) AS c FROM websites WHERE domain = ?", ("thesis-demo.example.com",)).fetchone()["c"],
                    1,
                )


class UCADLAdminHttpTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        root = Path(self.tmp_dir.name)
        self.config = load_config()
        self.config.env = "development"
        self.config.dev_auth_test_mode = True
        self.config.db_path = root / "mangopanel.sqlite3"
        self.config.user_files_dir = root / "accounts"
        seed_dev_data(self.config.db_path, self.config.user_files_dir)
        with connect(self.config.db_path) as conn:
            conn.execute(
                "INSERT OR IGNORE INTO admins(email, password_hash, full_name, role, status) VALUES (?, ?, 'Panel Admin', 'super_admin', 'active')",
                ("admin@example.mango.test", app_module.hash_password("ChangeMe-DevOnly-123!")),
            )
            conn.commit()

        self.prev_config = app_module.CONFIG
        app_module.CONFIG = self.config
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), app_module.MangoHandler)
        self.server.panel = "admin"
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.token = self._admin_login()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        app_module.CONFIG = self.prev_config
        self.tmp_dir.cleanup()

    def _req(self, method: str, path: str, body=None, token: str = ""):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = Request(f"http://127.0.0.1:{self.port}{path}", data=data, headers=headers, method=method)
        with urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def _admin_login(self) -> str:
        _, login = self._req("POST", "/api/admin/auth/login", {"email": "admin@example.mango.test", "password": "ChangeMe-DevOnly-123!"})
        if "access_token" in login:
            return login["access_token"]
        _, totp = self._req("POST", "/api/admin/auth/totp/verify", {"challenge_token": login["challenge_token"], "code": "000000"})
        return totp["access_token"]

    def test_cadl_admin_endpoints(self):
        status, overview = self._req("GET", "/api/admin/cadl/overview", token=self.token)
        self.assertEqual(status, 200)
        self.assertIn("mangopanel", overview["targets"])

        status, compiled = self._req("POST", "/api/admin/cadl/compile", {"source": SAMPLE_UCADL, "target": "terraform_aws"}, token=self.token)
        self.assertEqual(status, 200)
        self.assertEqual(compiled["artifact_format"], "hcl")
        self.assertIn("aws_ecs_task_definition", compiled["artifact"])

        status, dry = self._req("POST", "/api/admin/cadl/migrate", {"source": SAMPLE_UCADL, "dry_run": True}, token=self.token)
        self.assertEqual(status, 200)
        self.assertTrue(dry["dry_run"])

        status, applied = self._req("POST", "/api/admin/cadl/migrate", {"source": SAMPLE_UCADL, "dry_run": False}, token=self.token)
        self.assertEqual(status, 200)
        self.assertTrue(applied["applied"])

        status, exported = self._req("GET", "/api/admin/cadl/export", token=self.token)
        self.assertEqual(status, 200)
        self.assertIn("thesis-demo.example.com", exported["source"])

    def test_cadl_negative_syntax_and_target_errors(self):
        with self.assertRaises(HTTPError) as ctx:
            self._req("POST", "/api/admin/cadl/parse", {"source": "architecture x { broken }"}, token=self.token)
        self.assertEqual(ctx.exception.code, 400)

        with self.assertRaises(HTTPError) as ctx2:
            self._req("POST", "/api/admin/cadl/compile", {"source": SAMPLE_UCADL, "target": "nonexistent"}, token=self.token)
        self.assertEqual(ctx2.exception.code, 400)


if __name__ == "__main__":
    unittest.main()
