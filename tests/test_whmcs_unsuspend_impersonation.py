import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mangopanel import app as mp_app
from mangopanel import db as mp_db
from mangopanel.agent import Agent
from mangopanel.config import Config
from mangopanel.security import hash_password


class WhmcsUnsuspendImpersonationTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        root = Path(self.tmpdir.name)
        self.orig_app_cfg = mp_app.CONFIG
        cfg = Config()
        cfg.db_path = root / "panel.sqlite3"
        cfg.data_dir = root
        cfg.account_root = root / "accounts"
        cfg.backup_root = root / "backups"
        cfg.agent_mode = "simulate"
        cfg.agent_inline = True
        cfg.dev_auth_test_mode = True
        cfg.public_host = "127.0.0.1"
        self.test_cfg = cfg
        mp_app.CONFIG = cfg

        mp_db.seed_dev_data(cfg.db_path, cfg.account_root)
        Agent(cfg).run_all()

        with mp_db.connect(cfg.db_path) as conn:
            conn.execute(
                "INSERT INTO admins(email, password_hash, full_name, status) VALUES (?, ?, ?, 'active')",
                ("whmcs-admin@example.com", hash_password("AdminPass123!"), "Admin"),
            )
            self.admin_id = conn.execute(
                "SELECT id FROM admins WHERE email = 'whmcs-admin@example.com'"
            ).fetchone()["id"]
            self.user_id = conn.execute(
                "INSERT INTO users(email, password_hash, full_name, status) VALUES (?, ?, ?, 'active')",
                ("whmcs-client@example.com", hash_password("ClientPass123!"), "WHMCS Client"),
            ).lastrowid
            plan_id = conn.execute("SELECT id FROM plans ORDER BY id LIMIT 1").fetchone()["id"]
            node_id = conn.execute("SELECT id FROM nodes ORDER BY id LIMIT 1").fetchone()["id"]
            self.account_id = conn.execute(
                """
                INSERT INTO hosting_accounts(user_id, plan_id, node_id, username, base_path, status)
                VALUES (?, ?, ?, 'u009999', ?, 'suspended')
                """,
                (self.user_id, plan_id, node_id, str(cfg.account_root / "u009999")),
            ).lastrowid
            self.integration_id = conn.execute(
                """
                INSERT INTO whmcs_integrations(name, token_hash, public_url, allowed_ips_json, enabled)
                VALUES ('WHMCS', 'hash-1', 'https://panel.example.com', '["127.0.0.1/32"]', 1)
                """,
            ).lastrowid
            conn.execute(
                """
                INSERT INTO whmcs_services(integration_id, service_id, client_id, account_id, user_id, domain, state)
                VALUES (?, 91, 12, ?, ?, 'example-whmcs.com', 'suspended')
                """,
                (self.integration_id, self.account_id, self.user_id),
            )
            conn.commit()

    def tearDown(self):
        mp_app.CONFIG = self.orig_app_cfg
        self.tmpdir.cleanup()

    def _make_handler(self, body=None, path="/"):
        handler = mp_app.MangoHandler.__new__(mp_app.MangoHandler)
        handler.path = path
        handler.headers = {"Host": "panel.example.com", "X-Forwarded-Proto": "https"}
        handler.client_address = ("127.0.0.1", 12345)
        handler.read_json = lambda: body if body is not None else {}
        captured = {}

        def json_response(payload, status=mp_app.HTTPStatus.OK):
            captured["status"] = int(status)
            captured["payload"] = payload

        handler.json_response = json_response
        handler._captured = captured
        handler._sent = {}
        handler.send_response = lambda code: handler._sent.__setitem__("status", int(code))
        handler.send_header = lambda k, v: None
        handler.end_headers = lambda: None
        handler.wfile = io.BytesIO()
        return handler

    def test_suspended_whmcs_blocks_login_as_until_admin_unsuspend(self):
        admin_actor = {"id": self.admin_id, "actor_type": "admin", "permissions": ["*"]}

        handler = self._make_handler()
        with self.assertRaises(mp_app.ApiError) as ctx:
            handler.admin_api("POST", f"/api/admin/clients/{self.user_id}/login-as", {}, admin_actor)
        self.assertIn("whmcs_service_access_denied", str(ctx.exception))

        with patch("mangopanel.app.sync_account_suspension_marker"), patch("mangopanel.stack.sync_account_suspension_marker"):
            unsuspend_handler = self._make_handler()
            unsuspend_handler.admin_api("POST", f"/api/admin/hosting-accounts/{self.account_id}/unsuspend", {}, admin_actor)
        self.assertEqual(unsuspend_handler._captured["payload"]["status"], "active")

        with mp_db.connect(self.test_cfg.db_path) as conn:
            svc = conn.execute("SELECT state FROM whmcs_services WHERE account_id = ?", (self.account_id,)).fetchone()
        self.assertEqual(svc["state"], "active")

        login_handler = self._make_handler()
        login_handler.admin_api("POST", f"/api/admin/clients/{self.user_id}/login-as", {}, admin_actor)
        client_url = login_handler._captured["payload"]["client_url"]
        imp_token = client_url.split("#mp_impersonation_token=", 1)[1]

        ex_handler = self._make_handler({"impersonation_token": imp_token})
        ex_handler.exchange_impersonation()
        self.assertEqual(ex_handler._sent["status"], 200)
        ex_payload = json.loads(ex_handler.wfile.getvalue().decode("utf-8"))
        self.assertIn("access_token", ex_payload)

    def test_admin_unsuspend_does_not_reactivate_terminated_whmcs_service(self):
        with mp_db.connect(self.test_cfg.db_path) as conn:
            conn.execute("UPDATE whmcs_services SET state = 'terminated' WHERE account_id = ?", (self.account_id,))
            conn.execute("UPDATE hosting_accounts SET status = 'hard_suspended' WHERE id = ?", (self.account_id,))
            conn.execute(
                "INSERT INTO account_stacks(account_id, compose_path, status) VALUES (?, '', 'stopped')",
                (self.account_id,),
            )
            conn.commit()

        admin_actor = {"id": self.admin_id, "actor_type": "admin", "permissions": ["*"]}
        with patch("mangopanel.app.sync_account_suspension_marker"), patch("mangopanel.stack.sync_account_suspension_marker"):
            handler = self._make_handler()
            handler.admin_api("POST", f"/api/admin/hosting-accounts/{self.account_id}/unsuspend", {}, admin_actor)

        with mp_db.connect(self.test_cfg.db_path) as conn:
            svc = conn.execute("SELECT state FROM whmcs_services WHERE account_id = ?", (self.account_id,)).fetchone()
        self.assertEqual(svc["state"], "terminated")


if __name__ == "__main__":
    unittest.main()
