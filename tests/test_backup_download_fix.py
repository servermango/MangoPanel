import gzip
import json
import tempfile
import unittest
import urllib.request
import uuid
from pathlib import Path

from mangopanel import app as app_module
from mangopanel.agent import Agent
from mangopanel.config import Config
from mangopanel.db import connect, seed_dev_data
from tests.test_phase3_routes import ClientApiServer


class BackupDownloadFixTests(unittest.TestCase):
    def make_config(self, root):
        config = Config()
        config.db_path = root / "mangopanel.sqlite3"
        config.data_dir = root
        config.account_root = root / "accounts"
        config.agent_mode = "simulate"
        config.agent_inline = True
        config.dev_auth_test_mode = True
        return config

    def api_json(self, base_url, method, path, body=None, token=None, account_id=None):
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if account_id is not None:
            headers["X-Hosting-Account-ID"] = str(account_id)
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(base_url + path, data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def test_backup_display_path_scoped_download_token_cookie_and_multi_account(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = self.make_config(root)
            seed_dev_data(config.db_path, config.account_root)
            Agent(config).run_all()

            with connect(config.db_path) as conn:
                owner = conn.execute("SELECT id, email FROM users ORDER BY id LIMIT 1").fetchone()
                first = conn.execute("SELECT * FROM hosting_accounts WHERE user_id = ? ORDER BY id LIMIT 1", (owner["id"],)).fetchone()
                uname = first["username"]
                second_username = f"{uname}x1"
                second_base = str(config.account_root / second_username)
                cur = conn.execute(
                    "INSERT INTO hosting_accounts(user_id, plan_id, node_id, username, base_path, status) VALUES (?, ?, ?, ?, ?, ?)",
                    (owner["id"], first["plan_id"], first["node_id"], second_username, second_base, "suspended"),
                )
                second_id = cur.lastrowid
                admin = conn.execute("SELECT id, email FROM admins ORDER BY id LIMIT 1").fetchone()
                admin_token = app_module.create_jwt(
                    {"sub": admin["id"], "actor_type": "admin", "purpose": "access", "jti": uuid.uuid4().hex},
                    config.jwt_secret,
                    300,
                )

            with ClientApiServer(config) as server:
                owner_token = server.login()

                created_1 = server.request("POST", "/api/client/backups", token=owner_token)
                b1 = created_1["backup_id"]

                with connect(config.db_path) as conn:
                    bdir = config.account_root / second_username / "backups"
                    bdir.mkdir(parents=True, exist_ok=True)
                    b2_file = bdir / "backup-manual-test.tar.gz"
                    with gzip.open(b2_file, "wb") as gz:
                        gz.write(b"second-account-backup-payload")
                    cur = conn.execute(
                        "INSERT INTO backups(account_id, kind, status, artifact_path, completed_at) VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)",
                        (second_id, "manual", "completed", str(b2_file)),
                    )
                    b2 = cur.lastrowid

                # 1. Verify GET /api/client/backups returns /home/<user>/... display_path, not host path
                list_2 = self.api_json(server.base_url, "GET", "/api/client/backups", token=admin_token, account_id=second_id)["backups"]
                row2 = next(b for b in list_2 if b["id"] == b2)
                self.assertEqual(row2["display_path"], f"/home/{second_username}/backups/backup-manual-test.tar.gz")
                self.assertEqual(row2["artifact_path"], row2["display_path"])
                self.assertNotIn(str(config.account_root), row2["display_path"])
                self.assertTrue(row2["file_exists"])
                self.assertEqual(row2["file_size_bytes"], b2_file.stat().st_size)

                # 2. Mint scoped download-token for second account (as admin & as owner) and download via plain URL (no headers)
                for tok in (admin_token, owner_token):
                    tok_res = self.api_json(server.base_url, "POST", f"/api/client/backups/{b2}/download-token", body={}, token=tok, account_id=second_id)
                    dl_url = server.base_url + tok_res["download_url"]
                    with urllib.request.urlopen(dl_url, timeout=5) as resp:
                        self.assertEqual(resp.status, 200)
                        self.assertTrue(resp.read().startswith(b"\x1f\x8b"))

                # 3. Scoped download token must NOT work on other endpoints or other backup IDs
                dl_token = tok_res["token"]
                self.assertEqual(server.request_error("GET", "/api/client/home", token=dl_token)[0], 401)
                self.assertEqual(server.request_error("GET", f"/api/client/backups/{b1}/download?token={dl_token}")[0], 401)

                # 4. Cookie fallback works for GET /api/client/backups/<id>/download on first account
                req = urllib.request.Request(
                    f"{server.base_url}/api/client/backups/{b1}/download",
                    headers={"Cookie": f"mp_client_token={owner_token}"},
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertTrue(resp.read().startswith(b"\x1f\x8b"))


if __name__ == "__main__":
    unittest.main()