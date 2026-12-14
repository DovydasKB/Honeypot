import os
import tempfile
import unittest
from unittest.mock import patch

import app


class MitreDetectionTests(unittest.TestCase):
    def test_detects_techniques_from_commands_and_file_events(self):
        detections = app.identify_mitre_techniques(
            "nmap -sV 127.0.0.1\ncat /etc/shadow\n",
            "OPEN /root/etc/passwd\n",
        )

        by_id = {detection["id"]: detection for detection in detections}
        self.assertIn("T1046", by_id)
        self.assertIn("T1003.008", by_id)
        self.assertIn("T1087.001", by_id)
        self.assertIn("T1059.004", by_id)
        self.assertEqual(by_id["T1003.008"]["evidence"], ["cat /etc/shadow"])

    def test_detects_user_network_credentials_and_archive_techniques(self):
        detections = app.identify_mitre_techniques(
            "whoami\nip addr\nss -tulpn\n"
            "cat /root/backups/.env\n"
            "tar -czf /tmp/demo.tar.gz /root/backups\n"
            "getent passwd\n",
            "OPEN /etc/resolv.conf\n"
            "OPEN /app/runtime/demo/root/backups/.env\n"
            "CREATE /tmp/demo.tar.gz\n",
        )

        by_id = {detection["id"]: detection for detection in detections}
        self.assertIn("T1016", by_id)
        self.assertIn("T1033", by_id)
        self.assertIn("T1049", by_id)
        self.assertIn("T1087.001", by_id)
        self.assertIn("T1552.001", by_id)
        self.assertIn("T1560.001", by_id)

    def test_detects_additional_shell_script_techniques(self):
        detections = app.identify_mitre_techniques(
            "echo '*/5 * * * * run-backup' >> /etc/cron.d/backup\n"
            "printf payload | base64 --decode\n"
            "history -c\n"
            "useradd backup\n"
            "systemctl enable backup.service\n"
            "echo startup >> /root/.bashrc\n",
            "CREATE /etc/systemd/system/backup.service\n",
        )

        by_id = {detection["id"]: detection for detection in detections}
        for technique_id in (
            "T1053.003",
            "T1070.003",
            "T1136.001",
            "T1140",
            "T1543.002",
            "T1546.004",
        ):
            self.assertIn(technique_id, by_id)

    def test_detects_additional_discovery_persistence_and_defense_techniques(self):
        detections = app.identify_mitre_techniques(
            "ping -c 1 10.0.0.1\n"
            "echo startup > /etc/rc.local\n"
            "cat key >> /root/.ssh/authorized_keys\n"
            "modprobe demo\n"
            "iptables -F\n",
            "CREATE /etc/modules-load.d/demo.conf\n",
        )

        by_id = {detection["id"]: detection for detection in detections}
        for technique_id in (
            "T1018",
            "T1037.004",
            "T1098.004",
            "T1547.006",
            "T1562.004",
        ):
            self.assertIn(technique_id, by_id)


class SessionFileRouteTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.session_id = "2026-12-14_12-00-00_123"
        self.session_dir = os.path.join(self.temp_dir.name, self.session_id)
        os.makedirs(self.session_dir)
        with open(os.path.join(self.session_dir, ".complete"), "w") as marker:
            marker.write("")
        with open(os.path.join(self.session_dir, "commands.log"), "wb") as log:
            log.write(b"whoami\n")

        self.db_path_patch = patch.object(app, "DB_PATH", self.temp_dir.name)
        self.db_path_patch.start()
        app.app.config.update(TESTING=True)
        self.client = app.app.test_client()

    def tearDown(self):
        self.db_path_patch.stop()
        self.temp_dir.cleanup()

    def test_downloads_allowlisted_session_file(self):
        response = self.client.get(
            f"/session/{self.session_id}/files/commands.log/download"
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, b"whoami\n")
        self.assertIn("attachment", response.headers["Content-Disposition"])
        response.close()

    def test_detail_renders_detection_and_download_ui(self):
        response = self.client.get(f"/session/{self.session_id}")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"MITRE ATT&CK Technique Matches", response.data)
        self.assertIn(b"commands.log", response.data)
        self.assertIn(b"Delete", response.data)

    def test_dashboard_limits_visible_techniques_to_three(self):
        commands = "ip addr\nwhoami\nnmap 127.0.0.1\nps aux\n"
        with open(os.path.join(self.session_dir, "commands.log"), "wb") as log:
            log.write(commands.encode("utf-8"))

        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"T1016", response.data)
        self.assertIn(b"T1033", response.data)
        self.assertIn(b"T1046", response.data)
        self.assertIn(b"+2", response.data)
        self.assertNotIn(b"T1057", response.data)

    def test_detail_collapses_evidence_after_five_lines(self):
        commands = "\n".join(f"echo evidence-{index}" for index in range(1, 8))
        with open(os.path.join(self.session_dir, "commands.log"), "wb") as log:
            log.write(commands.encode("utf-8"))

        response = self.client.get(f"/session/{self.session_id}")
        page = response.data

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Show remaining 2 of 7 evidence lines", page)
        self.assertLess(page.index(b"echo evidence-5"), page.index(b"<details"))
        self.assertLess(page.index(b"<details"), page.index(b"echo evidence-6"))

    def test_rejects_unlisted_download_file(self):
        response = self.client.get(
            f"/session/{self.session_id}/files/.complete/download"
        )

        self.assertEqual(response.status_code, 404)

    def test_delete_requires_csrf_token_and_removes_session(self):
        response = self.client.post(f"/session/{self.session_id}/delete")
        self.assertEqual(response.status_code, 400)
        self.assertTrue(os.path.isdir(self.session_dir))

        with self.client.session_transaction() as client_session:
            client_session["csrf_token"] = "test-token"
        response = self.client.post(
            f"/session/{self.session_id}/delete",
            data={"csrf_token": "test-token"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertFalse(os.path.exists(self.session_dir))

    def test_delete_rejects_incomplete_session(self):
        os.remove(os.path.join(self.session_dir, ".complete"))
        with self.client.session_transaction() as client_session:
            client_session["csrf_token"] = "test-token"

        response = self.client.post(
            f"/session/{self.session_id}/delete",
            data={"csrf_token": "test-token"},
        )

        self.assertEqual(response.status_code, 409)
        self.assertTrue(os.path.isdir(self.session_dir))


if __name__ == "__main__":
    unittest.main()
