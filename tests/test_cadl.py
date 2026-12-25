import json
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request, urlopen

from mangopanel import app as app_module
from mangopanel.cadl import (
    UCADLSyntaxError,
    build_semantic_ir,
    compile_ucadl,
    export_mangopanel_to_ucadl,
    migrate_ucadl_to_mangopanel,
    parse_ucadl,
)
from mangopanel.config import load_config
from mangopanel.db import connect, seed_dev_data
from mangopanel.security import hash_password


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

    def test_syntax_error_reports_line_and_column(self):
        bad = "architecture broken {\n  site x {\n    domain \"missing-colon.com\"\n  }\n}\n"
        with self.assertRaises(UCADLSyntaxError) as ctx:
            parse_ucadl(bad)
        self.assertEqual(ctx.exception.line, 3)

    def test_compile_all_targets(self):
        for target in ("mangopanel", "terraform_aws", "docker_compose", "kubernetes"):
            res = compile_ucadl(SAMPLE_UCADL, target=target)
            self.assertEqual(res["target"], target)
            self.assertGreater(res["evaluation"]["portability_score"], 0)
            self.assertGreater(res["evaluation"]["semantic_fidelity_score"], 0)
            self.assertTrue(len(res["artifact"]) > 20)

        mp = compile_ucadl(SAMPLE_UCADL, target="mangopanel")
        self.assertEqual(mp["evaluation"]["portability_score"], 100.0)
        manifest = json.loads(mp["artifact"])
        self.assertEqual(manifest["plans"][0]["name"], "Thesis Pro")
        self.assertEqual(manifest["sites"][0]["domain"], "thesis-demo.example.com")

    def test_export_and_migrate_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "mangopanel.sqlite3"
            seed_dev_data(db_path, Path(tmp) / "accounts")

            with connect(db_path) as conn:
                # 1. Dry-run migration
                dry = migrate_ucadl_to_mangopanel(conn, SAMPLE_UCADL, dry_run=True)
                self.assertTrue(dry["dry_run"])
                self.assertFalse(dry["applied"])
                self.assertEqual(dry["errors"], [])
                self.assertIsNone(conn.execute("SELECT id FROM websites WHERE domain = ?", ("thesis-demo.example.com",)).fetchone())

                # 2. Apply migration
                applied = migrate_ucadl_to_mangopanel(conn, SAMPLE_UCADL, dry_run=False)
                self.assertTrue(applied["applied"])
                self.assertEqual(applied["errors"], [])

                site = conn.execute("SELECT * FROM websites WHERE domain = ?", ("thesis-demo.example.com",)).fetchone()
                self.assertIsNotNone(site)
                self.assertEqual(site["php_version"], "8.3")

                plan = conn.execute("SELECT * FROM plans WHERE name = ?", ("Thesis Pro",)).fetchone()
                self.assertIsNotNone(plan)
                # Storage block updated storage_mb/inode_limit on linked plan
                self.assertEqual(plan["storage_mb"], 45000)
                self.assertEqual(plan["inode_limit"], 450000)

                db_row = conn.execute("SELECT * FROM databases WHERE name = ?", ("thesis_app_db",)).fetchone()
                self.assertIsNotNone(db_row)

                mb_row = conn.execute("SELECT * FROM mailboxes WHERE email = ?", ("admin@thesis-demo.example.com",)).fetchone()
                self.assertIsNotNone(mb_row)

                # 3. Export live MangoPanel state back to UCADL and verify re-parse
                exported = export_mangopanel_to_ucadl(conn, architecture_name="live_export")
                self.assertIn("thesis-demo.example.com", exported)
                self.assertIn("thesis_app_db", exported)
                reparsed = compile_ucadl(exported, target="mangopanel")
                self.assertGreater(reparsed["ir"]["node_count"], 5)

                # 4. Idempotent re-apply
                reapply = migrate_ucadl_to_mangopanel(conn, SAMPLE_UCADL, dry_run=False)
                self.assertTrue(reapply["applied"])
                self.assertEqual(reapply["errors"], [])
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
                ("admin@example.mango.test", hash_password("ChangeMe-DevOnly-123!")),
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
        self.assertGreaterEqual(len(overview["samples"]), 2)

        status, compiled = self._req(
            "POST",
            "/api/admin/cadl/compile",
            {"source": SAMPLE_UCADL, "target": "terraform_aws"},
            token=self.token,
        )
        self.assertEqual(status, 200)
        self.assertEqual(compiled["artifact_format"], "hcl")
        self.assertIn("aws_db_instance", compiled["artifact"])

        status, dry = self._req(
            "POST",
            "/api/admin/cadl/migrate",
            {"source": SAMPLE_UCADL, "dry_run": True},
            token=self.token,
        )
        self.assertEqual(status, 200)
        self.assertTrue(dry["dry_run"])

        status, applied = self._req(
            "POST",
            "/api/admin/cadl/migrate",
            {"source": SAMPLE_UCADL, "dry_run": False},
            token=self.token,
        )
        self.assertEqual(status, 200)
        self.assertTrue(applied["applied"])

        status, exported = self._req("GET", "/api/admin/cadl/export", token=self.token)
        self.assertEqual(status, 200)
        self.assertIn("thesis-demo.example.com", exported["source"])


if __name__ == "__main__":
    unittest.main()
