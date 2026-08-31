from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PACKAGE_ROOT / "scripts"))

import install_3x_ui  # noqa: E402
import profile_builder  # noqa: E402
import provision_node  # noqa: E402
import redact  # noqa: E402
import ssh_runner  # noqa: E402
import state_store  # noqa: E402
import vps_input  # noqa: E402
from xui_api import XUIClient  # noqa: E402


class ToolTests(unittest.TestCase):
    def test_vps_input_rejects_secrets_and_bad_ports(self) -> None:
        valid = vps_input.validate_payload(
            {
                "vps_host": "203.0.113.10",
                "ssh_port": 2222,
                "ssh_user": "root",
                "auth_mode": "agent",
                "node_port": 8443,
            },
            check_key_path=False,
        )
        self.assertTrue(valid["valid"], valid)
        self.assertFalse(vps_input.validate_payload({"vps_host": "203.0.113.10", "ssh_port": 0, "ssh_user": "root"}, check_key_path=False)["valid"])
        self.assertFalse(vps_input.validate_payload({"vps_host": "https://203.0.113.10", "ssh_port": 2222, "ssh_user": "root"}, check_key_path=False)["valid"])
        self.assertFalse(vps_input.validate_payload({"vps_host": "203.0.113.10", "ssh_port": 2222, "ssh_user": "root", "password": "not accepted"}, check_key_path=False)["valid"])
        self.assertEqual(vps_input.validate_host("2001:db8::10"), [])

    def test_redaction_masks_common_credentials(self) -> None:
        value = "password: secret-value private key: abcdefghijklmnop 11111111-1111-4111-8111-111111111111 vless://example"
        result = redact.redact_text(value)
        self.assertNotIn("secret-value", result)
        self.assertNotIn("abcdefghijklmnop", result)
        self.assertNotIn("11111111-1111-4111-8111-111111111111", result)
        self.assertIn("[REDACTED]", result)

    def test_ssh_argv_uses_port_and_identity_without_password(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            key_path = Path(directory) / "id_ed25519"
            key_path.write_text("fixture", encoding="utf-8")
            os.chmod(key_path, 0o600)
            argv = ssh_runner.build_ssh_argv("203.0.113.10", 2222, "root", str(key_path))
        self.assertEqual(argv[0], "ssh")
        self.assertIn("-p", argv)
        self.assertIn("2222", argv)
        self.assertIn("-i", argv)
        self.assertIn("IdentitiesOnly=yes", argv)
        self.assertNotIn("password", " ".join(argv).lower())

    def test_port_listener_check_does_not_assume_8443(self) -> None:
        parser = ssh_runner.build_parser()
        args = parser.parse_args(
            [
                "operation",
                "--host",
                "203.0.113.10",
                "--port",
                "2222",
                "--user",
                "root",
                "--operation",
                "port-listen",
            ]
        )
        result = ssh_runner.run_operation(args)
        self.assertEqual(result["status"], "failed")
        self.assertIn("explicitly supplied", result["error"])

    def test_profile_builder_replaces_only_expected_fields(self) -> None:
        client_ids = [str(uuid.uuid4()) for _ in range(3)]
        node = {
            "schema_version": 1,
            "address": "203.0.113.10",
            "port": 8443,
            "remark": "My-VPS",
            "sni": "example.com",
            "public_key": "abcdefghijklmnop1234567890",
            "short_id": "0123456789abcdef",
            "clients": [
                {"name": "Desktop", "uuid": client_ids[0]},
                {"name": "Android", "uuid": client_ids[1]},
                {"name": "iPhone-iPad", "uuid": client_ids[2]},
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            node_path = root / "node.json"
            node_path.write_text(json.dumps(node), encoding="utf-8")
            output_dir = root / "profiles"
            result = profile_builder.build(SimpleNamespace(node_file=str(node_path), output_dir=str(output_dir), template_dir=str(PACKAGE_ROOT / "assets" / "templates"), overwrite=False, validate_only=False))
            self.assertEqual(result["status"], "succeeded")
            for client in ("desktop", "android", "ios"):
                output = output_dir / f"vps-node-setup-{client}.yaml"
                text = output.read_text(encoding="utf-8")
                self.assertNotIn("YOUR_", text)
                self.assertIn("MATCH,Proxy", text)
                self.assertNotIn("private key", text.lower())
                self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                profile_builder.build(SimpleNamespace(node_file=str(node_path), output_dir=str(output_dir), template_dir=str(PACKAGE_ROOT / "assets" / "templates"), overwrite=False, validate_only=False))

    def test_state_store_rejects_secret_like_result(self) -> None:
        with self.assertRaises(ValueError):
            state_store.ensure_safe_text("password: should-not-be-stored", "result")

    def test_state_store_validates_target_metadata(self) -> None:
        args = SimpleNamespace(
            state_file="/tmp/vps-node-setup-test-state.json",
            run_id="run-001",
            host="not a host",
            ssh_port=2222,
            ssh_user="root",
        )
        with self.assertRaises(ValueError):
            state_store.init_state(args)

    def test_installer_fixture_hash_check(self) -> None:
        content = b"#!/bin/sh\necho fixture\n"
        expected = hashlib.sha256(content).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "install.sh"
            path.write_bytes(content)
            result = install_3x_ui.verify_file(path, expected)
        self.assertTrue(result["sha256_matches"])

    def test_panel_url_requires_local_tunnel_or_https(self) -> None:
        self.assertEqual(XUIClient("http://127.0.0.1:18080").base_url, "http://127.0.0.1:18080")
        with self.assertRaises(ValueError):
            XUIClient("http://198.51.100.20:2053")
        self.assertEqual(XUIClient("https://panel.example.com", allow_remote=True).base_url, "https://panel.example.com")

    def test_provision_payload_uses_three_clients_and_reality_mapping(self) -> None:
        args = SimpleNamespace(
            remark="My-VPS",
            node_port=8443,
            reality_target="example.com:443",
            reality_sni="example.com",
        )
        clients = [
            {"id": str(uuid.uuid4()), "email": key, "flow": "xtls-rprx-vision"}
            for key, _ in provision_node.CLIENTS
        ]
        payload = provision_node._make_payload(args, "private-key-kept-in-memory", "0123456789abcdef", clients)
        self.assertEqual(payload["protocol"], "vless")
        self.assertEqual(payload["streamSettings"]["security"], "reality")
        self.assertEqual(len(payload["settings"]["clients"]), 3)
        self.assertEqual(payload["streamSettings"]["realitySettings"]["serverNames"], ["example.com"])
        self.assertEqual(payload["streamSettings"]["realitySettings"]["shortIds"], ["0123456789abcdef"])


if __name__ == "__main__":
    unittest.main()
