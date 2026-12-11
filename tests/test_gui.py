import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import jsm_assets
import jsm_gui


HOST = "127.0.0.1:12345"
ORIGIN = {"Origin": f"http://{HOST}"}
CAPABILITY = {"X-JSM-Capability": "private-capability"}
ENV = {"ATLASSIAN_SITE": "example.atlassian.net", "ATLASSIAN_EMAIL": "user@example.com",
       "ATLASSIAN_API_TOKEN": "secret", "ATLASSIAN_CLOUD_ID": "",
       "ATLASSIAN_WORKSPACE_ID": ""}


class GuiTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=Path.home())
        self.addCleanup(tmp.cleanup)
        self.path = str(Path(tmp.name).resolve())
        self.app = jsm_gui.create_app(HOST, "private-capability")
        self.client = self.app.test_client()
        self.env = patch.dict(os.environ, ENV)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.verify = patch.object(jsm_gui, "verify_target",
                                   return_value=("11111111-1111-1111-1111-111111111111",
                                                 "22222222-2222-2222-2222-222222222222"))
        self.verify.start()
        self.addCleanup(self.verify.stop)
        self.base = f"http://{HOST}"
        self.client.post("/authenticate", base_url=self.base, headers={**ORIGIN, **CAPABILITY},
                         data={"capability": "private-capability"})
        with self.client.session_transaction(base_url=self.base) as sess:
            self.csrf = sess["csrf"]

    def post(self, url, data):
        return self.client.post(url, base_url=self.base, headers={**ORIGIN, **CAPABILITY},
                                data={"csrf": self.csrf, **data}, follow_redirects=True)

    def wait(self, response):
        for _ in range(100):
            if b"Activity: running" not in response.data:
                return response
            time.sleep(.01)
            response = self.client.get(response.request.path, base_url=self.base, headers=CAPABILITY)
        self.fail("job did not finish")

    def snapshot(self):
        snap = Path(self.path) / "20260101" / "ASSET"
        snap.mkdir(parents=True)
        (snap / jsm_assets.META_FILE).write_text('{"key": "ASSET"}')
        return self.path

    def test_security_guards(self):
        self.assertEqual(self.client.get("/", base_url="http://evil.test").status_code, 400)
        self.assertEqual(self.client.post("/operation/backup", base_url=self.base,
                                          data={"csrf": self.csrf}).status_code, 403)
        self.assertEqual(self.client.post("/operation/backup", base_url=self.base,
                                          headers={"Origin": "http://evil.test", **CAPABILITY},
                                          data={"csrf": self.csrf}).status_code, 403)
        self.assertEqual(self.client.post("/operation/backup", base_url=self.base,
                                          headers={**ORIGIN, **CAPABILITY}, data={"csrf": "bad"}).status_code, 403)
        anonymous = self.app.test_client()
        self.assertEqual(anonymous.get("/status/test", base_url=self.base, headers=CAPABILITY).status_code, 403)
        self.assertEqual(anonymous.post("/authenticate", base_url=self.base, headers={**ORIGIN, **CAPABILITY},
                                        data={"capability": "wrong"}).status_code, 403)

    def test_cookie_replay_cannot_read_or_write_without_capability(self):
        replay = self.app.test_client()
        cookie = self.client.get_cookie("session", domain="127.0.0.1")
        replay.set_cookie("session", cookie.value, domain="127.0.0.1")
        shell = replay.get("/", base_url=self.base)
        self.assertEqual(shell.status_code, 200)
        self.assertNotIn(self.csrf.encode(), shell.data)
        for path in ("/app", "/status/test"):
            self.assertEqual(replay.get(path, base_url=self.base).status_code, 403)
            self.assertEqual(replay.get(path, base_url=self.base,
                                        headers={"X-JSM-Capability": "wrong"}).status_code, 403)
        for path in ("/operation/restore", "/confirm"):
            self.assertEqual(replay.post(path, base_url=self.base, headers=ORIGIN,
                                         data={"csrf": self.csrf}).status_code, 403)
        preflight = replay.options("/app", base_url=self.base, headers={
            "Origin": "http://127.0.0.1:54321", "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "X-JSM-Capability"})
        self.assertNotIn("Access-Control-Allow-Origin", preflight.headers)
        self.assertIn(self.csrf.encode(), self.client.get(
            "/app", base_url=self.base, headers=CAPABILITY).data)
        self.assertEqual(self.app.test_client().get(
            "/app", base_url=self.base, headers=CAPABILITY).status_code, 403)

    def test_target_verification_rejects_mismatched_ids(self):
        self.verify.stop()
        cloud = "11111111-1111-1111-1111-111111111111"
        workspace = "22222222-2222-2222-2222-222222222222"
        with patch("jsm_gui.requests.get") as get:
            get.return_value.json.side_effect = [
                {"cloudId": cloud}, {"values": [{"workspaceId": workspace}]}]
            cfg = jsm_assets.Config()
            self.assertEqual(jsm_gui.verify_target(cfg), (cloud, workspace))
            self.assertFalse(get.call_args_list[0].kwargs.get("auth"))
            self.assertFalse(get.call_args_list[1].kwargs["allow_redirects"])
            get.return_value.json.side_effect = [{"cloudId": cloud}]
            cfg.cloud_id = "33333333-3333-3333-3333-333333333333"
            with self.assertRaisesRegex(jsm_gui.TargetError, "does not match"):
                jsm_gui.verify_target(cfg)
            cfg.cloud_id = cloud
            cfg.workspace_id = "33333333-3333-3333-3333-333333333333"
            get.return_value.json.side_effect = [
                {"cloudId": cloud}, {"values": [{"workspaceId": workspace}]}]
            with self.assertRaisesRegex(jsm_gui.TargetError, "not accessible"):
                jsm_gui.verify_target(cfg)

    def test_backup_options_and_partial_failure(self):
        path = str(Path(self.path) / "backups")
        with patch.object(jsm_assets, "run_backup", return_value=2) as run:
            response = self.post("/operation/backup", {"path": path,
                "schemas": "ASSET\nVEND", "delay": "0.5", "azure": "on"})
            response = self.wait(response)
        self.assertIn(b"Activity: partial", response.data)
        self.assertEqual(run.call_args.kwargs, {"output": path, "only": ["ASSET", "VEND"],
                                                "azure": True, "delay": .5})

    def test_restore_dry_run_and_confirmation(self):
        path = self.snapshot()
        with patch.object(jsm_assets, "run_restore", return_value=0) as run:
            preview = self.post("/operation/restore", {"path": path, "schemas": "ASSET",
                                                       "dry_run": "on", "delay": "0.3"})
            self.assertIn(b"Activity: success", self.wait(preview).data)
            self.assertTrue(run.call_args.kwargs["dry_run"])
            run.reset_mock()
            review = self.post("/operation/restore", {"path": path, "schemas": "ASSET",
                                                       "overwrite": "on", "delay": "0.3"})
            review = self.wait(review)
            self.assertIn(b"example.atlassian.net", review.data)
            self.assertIn(b"20260101", review.data)
            self.assertIn(b"ASSET", review.data)
            self.assertIn(b"Overwrite: yes", review.data)
            run.assert_not_called()
            nonce = re.search(rb'name="nonce" value="([^"]+)', review.data).group(1).decode()
            denied = self.post("/confirm", {"nonce": nonce})
            self.assertIn(b"not confirmed", denied.data)
            self.post("/confirm", {"nonce": nonce, "confirm": "on"})
            run.assert_not_called()
            review = self.post("/operation/restore", {"path": path, "schemas": "ASSET",
                                                       "overwrite": "on", "delay": "0.3"})
            review = self.wait(review)
            nonce = re.search(rb'name="nonce" value="([^"]+)', review.data).group(1).decode()
            done = self.post("/confirm", {"nonce": nonce, "confirm": "on"})
            self.assertIn(b"Activity: success", self.wait(done).data)
            self.assertEqual(run.call_args.kwargs["path"], str(Path(path) / "20260101"))
            self.assertFalse(run.call_args.kwargs["create_structure"])
            self.assertTrue(run.call_args.kwargs["overwrite"])
            self.assertTrue(run.call_args.kwargs["assume_yes"])
            self.post("/confirm", {"nonce": nonce, "confirm": "on"})
            self.assertEqual(run.call_count, 1)

    def test_failure_warnings_and_responsiveness(self):
        release = threading.Event()
        self.addCleanup(release.set)

        def slow(*args, **kwargs):
            release.wait(5)
            jsm_assets.log.warning("secret https://example.invalid/?token=secret")
            return 0

        with patch.object(jsm_assets, "run_backup", side_effect=slow):
            response = self.post("/operation/backup", {"path": self.path, "delay": "0.3"})
            self.assertIn(b"running", response.data)
            start = time.perf_counter()
            self.assertEqual(self.client.get("/app", base_url=self.base, headers=CAPABILITY).status_code, 200)
            self.assertLess(time.perf_counter() - start, .2)
            release.set()
            result = self.wait(response)
            self.assertIn(b"Activity: partial", result.data)
            self.assertNotIn(b"secret", result.data)
        def unresolved(*args, **kwargs):
            jsm_assets.log.info("Restore finished: {'unresolved_refs': 2}")
            return 0
        path = self.snapshot()
        with patch.object(jsm_assets, "run_restore", side_effect=unresolved):
            result = self.wait(self.post("/operation/restore", {"path": path,
                                                                 "delay": "0.3", "dry_run": "on"}))
            self.assertIn(b"Activity: partial", result.data)
        with patch.object(jsm_assets, "run_backup", side_effect=RuntimeError("secret")):
            result = self.wait(self.post("/operation/backup", {"path": self.path, "delay": "0.3"}))
            self.assertIn(b"Activity: failure", result.data)
            self.assertNotIn(b"secret", result.data)

    def test_invalid_configuration_and_inputs(self):
        with patch.dict(os.environ, {"ATLASSIAN_SITE": "evil.example"}):
            response = self.post("/operation/backup", {"path": self.path, "delay": "0.3"})
            self.assertIn(b"ATLASSIAN_SITE must", response.data)
        response = self.post("/operation/backup", {"path": self.path, "delay": "nan"})
        self.assertIn(b"API delay", response.data)

    def test_paths_are_confined_to_home(self):
        home = Path.home().resolve()
        outside_link = Path(self.path) / "outside"
        outside_link.symlink_to(home.parent, target_is_directory=True)
        inside_link = Path(self.path) / "inside"
        inside_link.symlink_to(self.path, target_is_directory=True)
        rejected = [str(home.parent), str(home.parent / (home.name + "-sibling")),
                    str(home / ".." / (home.name + "-sibling")), str(outside_link)]
        for kind in ("backup", "restore"):
            with patch.object(jsm_assets, "run_backup") as backup, \
                 patch.object(jsm_assets, "run_restore") as restore:
                for path in rejected:
                    with self.subTest(kind=kind, path=path):
                        response = self.post(f"/operation/{kind}", {"path": path, "delay": "0.3"})
                        self.assertIn(b"inside your home directory", response.data)
                backup.assert_not_called()
                restore.assert_not_called()
        accepted = [(str(home), str(home)), (str(inside_link), self.path),
                    (os.path.relpath(self.path), self.path),
                    ("~/" + str(Path(self.path).relative_to(home)), self.path)]
        for path, expected in accepted:
            with self.subTest(path=path), patch.object(jsm_assets, "run_backup", return_value=0) as run:
                response = self.post("/operation/backup", {"path": path, "delay": "0.3"})
                self.assertIn(b"Activity: success", self.wait(response).data)
                self.assertEqual(run.call_args.kwargs["output"], expected)

    def test_restore_rejects_external_snapshot_schema_and_metadata_symlinks(self):
        with tempfile.TemporaryDirectory() as outside:
            external = Path(outside)
            schema = external / "ASSET"
            schema.mkdir()
            (schema / jsm_assets.META_FILE).write_text('{"key": "ASSET"}')
            root = Path(self.path)
            cases = [
                (root / "snapshot", external, True),
                (root / "snapshot" / "ASSET", schema, True),
                (root / "snapshot" / "ASSET" / jsm_assets.META_FILE,
                 schema / jsm_assets.META_FILE, False),
            ]
            for link, target, is_dir in cases:
                with self.subTest(link=link):
                    link.parent.mkdir(parents=True, exist_ok=True)
                    link.symlink_to(target, target_is_directory=is_dir)
                    with patch.object(jsm_assets, "run_restore") as restore:
                        for dry_run in ("", "on"):
                            response = self.post("/operation/restore", {
                                "path": self.path, "delay": "0.3", "dry_run": dry_run})
                            self.assertIn(b"inside your home directory", response.data)
                        restore.assert_not_called()
                    link.unlink()

    def test_restore_rechecks_data_symlinks_after_confirmation(self):
        path = self.snapshot()
        schema = Path(path) / "20260101" / "ASSET"
        (schema / jsm_assets.META_FILE).write_text(
            '{"key":"ASSET","name":"Assets","object_types":'
            '[{"name":"Device","id":"1","attributes":[]}]}')
        with tempfile.TemporaryDirectory() as outside, \
             patch.object(jsm_assets, "AssetsAPI") as api:
            external = Path(outside) / "data.json"
            external.write_text("[]")
            api.return_value.list_schemas.return_value = [
                {"objectSchemaKey": "ASSET", "id": "1", "name": "Assets"}]
            api.return_value.list_object_types.return_value = [{"name": "Device", "id": "1"}]
            api.return_value.get_type_attributes.return_value = []
            api.return_value.aql_all.return_value = []
            review = self.wait(self.post("/operation/restore", {"path": path, "delay": "0.3"}))
            nonce = re.search(rb'name="nonce" value="([^"]+)', review.data).group(1).decode()
            (schema / "Device.json").symlink_to(external)
            dry = self.wait(self.post("/operation/restore", {
                "path": path, "delay": "0.3", "dry_run": "on"}))
            self.assertIn(b"Activity: failure", dry.data)
            done = self.wait(self.post("/confirm", {"nonce": nonce, "confirm": "on"}))
            self.assertIn(b"Activity: failure", done.data)
            self.assertEqual(external.read_text(), "[]")
            api.return_value.create_object.assert_not_called()

    def test_restore_rechecks_schema_symlink_after_confirmation(self):
        path = self.snapshot()
        schema = Path(path) / "20260101" / "ASSET"
        with tempfile.TemporaryDirectory() as outside:
            external = Path(outside) / "ASSET"
            external.mkdir()
            (external / jsm_assets.META_FILE).write_text('{"key":"ASSET"}')
            review = self.wait(self.post("/operation/restore", {"path": path, "delay": "0.3"}))
            nonce = re.search(rb'name="nonce" value="([^"]+)', review.data).group(1).decode()
            (schema / jsm_assets.META_FILE).unlink()
            schema.rmdir()
            schema.symlink_to(external, target_is_directory=True)
            with patch.object(jsm_assets, "AssetsAPI") as api:
                done = self.wait(self.post("/confirm", {"nonce": nonce, "confirm": "on"}))
                self.assertIn(b"Activity: failure", done.data)
                api.assert_not_called()

    def test_restore_allows_contained_links_and_cli_external_paths(self):
        with tempfile.TemporaryDirectory() as outside:
            external = Path(outside)
            schema = external / "ASSET"
            schema.mkdir()
            (schema / jsm_assets.META_FILE).write_text('{"key":"ASSET"}')
            self.assertEqual(jsm_assets.resolve_snapshot(outside), external)
            self.snapshot()
            link = Path(self.path) / "20260102"
            link.symlink_to(Path(self.path) / "20260101", target_is_directory=True)
            with patch.object(jsm_assets, "run_restore", return_value=0) as restore:
                result = self.wait(self.post("/operation/restore", {
                    "path": str(link), "delay": "0.3", "dry_run": "on"}))
                self.assertIn(b"Activity: success", result.data)
                self.assertEqual(restore.call_args.kwargs["path"],
                                 str(Path(self.path) / "20260101"))

    def test_restore_rejects_external_keymap_symlink(self):
        path = self.snapshot()
        schema = Path(path) / "20260101" / "ASSET"
        (schema / jsm_assets.META_FILE).write_text(
            '{"key":"ASSET","name":"Assets","object_types":[]}')
        with tempfile.TemporaryDirectory() as outside, \
             patch.object(jsm_assets, "AssetsAPI") as api, \
             patch.object(jsm_assets, "datetime") as clock:
            external = Path(outside) / "keymap.json"
            external.write_text("unchanged")
            def create_keymap_link(*args):
                (schema.parent / "_restore_keymap_20260101T000000Z.json").symlink_to(external)
                return datetime(2026, 1, 1, tzinfo=timezone.utc)

            clock.now.side_effect = create_keymap_link
            api.return_value.list_schemas.return_value = [
                {"objectSchemaKey": "ASSET", "id": "1", "name": "Assets"}]
            api.return_value.list_object_types.return_value = []
            review = self.wait(self.post("/operation/restore", {"path": path, "delay": "0.3"}))
            nonce = re.search(rb'name="nonce" value="([^"]+)', review.data).group(1).decode()
            done = self.wait(self.post("/confirm", {"nonce": nonce, "confirm": "on"}))
            self.assertIn(b"Activity: failure", done.data)
            self.assertTrue(clock.now.called)
            self.assertEqual(external.read_text(), "unchanged")

    def test_responsiveness_baseline(self):
        release = threading.Event()
        started = threading.Event()
        self.addCleanup(release.set)

        def slow(*args, **kwargs):
            started.set()
            return release.wait(5) and 0

        with patch.object(jsm_assets, "run_backup", side_effect=slow):
            self.post("/operation/backup", {"path": self.path, "delay": "0.3"})
            self.assertTrue(started.wait(2), "backup worker did not start")
            times = []
            for i in range(120):
                start = time.perf_counter()
                if i % 2:
                    response = self.post("/operation/backup", {"path": self.path, "delay": "invalid"})
                else:
                    response = self.client.get("/app", base_url=self.base, headers=CAPABILITY)
                self.assertEqual(response.status_code, 200)
                if i >= 20:
                    times.append((time.perf_counter() - start) * 1000)
            release.set()
        times.sort()
        print(f"\nMocked-operation responsiveness: p95={times[94]:.2f} ms, max={times[-1]:.2f} ms")
        self.assertLess(times[94], 200)


class CliTests(unittest.TestCase):
    def test_gui_flag_launches_without_cli_configuration(self):
        with patch.object(sys, "argv", ["jsm_assets.py", "--gui"]), \
             patch.object(jsm_gui, "launch") as launch:
            jsm_assets.main()
            launch.assert_called_once_with()

    def test_existing_help_and_missing_configuration(self):
        script = str(Path(jsm_assets.__file__))
        help_result = subprocess.run([sys.executable, script, "backup", "--help"],
                                     capture_output=True, text=True)
        self.assertEqual(help_result.returncode, 0)
        self.assertIn("--schema", help_result.stdout)
        env = os.environ.copy()
        env.pop("ATLASSIAN_SITE", None)
        result = subprocess.run([sys.executable, script, "backup"], env=env,
                                cwd=tempfile.gettempdir(), capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Missing required env var", result.stderr)


if __name__ == "__main__":
    unittest.main()
