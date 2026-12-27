import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from mcp_elicitation_form_verifier import (
    ElicitationError,
    ElicitationSessionStore,
    UrlSafetyPolicy,
    verify_elicitation_request,
)
from mcp_elicitation_form_verifier.cli import main


class TestMcpElicitationFormVerifier(unittest.TestCase):
    def test_valid_flat_form_schema(self):
        req = {
            "mode": "form",
            "message": "Configure backup",
            "requestedSchema": {
                "type": "object",
                "properties": {
                    "region": {"type": "string", "enum": ["us-east-1", "eu-west-1"], "default": "us-east-1"},
                    "retention_days": {"type": "integer", "minimum": 1, "maximum": 90},
                    "encrypt": {"type": "boolean", "default": True},
                },
                "required": ["region"],
            },
        }
        report = verify_elicitation_request(req)
        self.assertTrue(report.valid)
        self.assertEqual(report.mode, "form")
        self.assertEqual(len(report.property_names), 3)

    def test_rejects_nested_object_and_unknown_required(self):
        req = {
            "mode": "form",
            "message": "Nested form",
            "requestedSchema": {
                "type": "object",
                "properties": {
                    "nested": {"type": "object", "properties": {"a": {"type": "string"}}},
                },
                "required": ["missing_key"],
            },
        }
        report = verify_elicitation_request(req)
        self.assertFalse(report.valid)
        codes = {f.code for f in report.findings}
        self.assertIn("DISALLOWED_PROPERTY_TYPE", codes)
        self.assertIn("UNKNOWN_REQUIRED_FIELD", codes)

    def test_blocks_unsafe_url_private_ip_and_open_redirect(self):
        req = {
            "mode": "url",
            "elicitationId": "auth-1",
            "message": "Sign in",
            "url": "https://127.0.0.1:8080/login?redirect_uri=//attacker.example/steal",
        }
        report = verify_elicitation_request(req)
        self.assertFalse(report.valid)
        codes = {f.code for f in report.findings}
        self.assertIn("UNSAFE_URL_HOST", codes)
        self.assertIn("OPEN_REDIRECT_PARAM", codes)

    def test_allows_safe_https_url_with_allowlist(self):
        req = {
            "mode": "url",
            "elicitationId": "auth-2",
            "message": "Sign in",
            "url": "https://auth.example.com/authorize?next=https://auth.example.com/done",
        }
        policy = UrlSafetyPolicy(allowed_hosts=("example.com",))
        report = verify_elicitation_request(req, url_policy=policy)
        self.assertTrue(report.valid)

    def test_session_fsm_accept_and_replay_rejection(self):
        req = {
            "mode": "form",
            "message": "Enter contact",
            "requestedSchema": {
                "type": "object",
                "properties": {
                    "email": {"type": "string", "format": "email"},
                    "tier": {"type": "string", "enum": ["free", "pro"], "default": "free"},
                },
                "required": ["email"],
            },
        }
        store = ElicitationSessionStore(default_ttl_ms=10_000)
        store.register("e1", req, now_ms=1000)
        res = store.resolve("e1", "accept", now_ms=2000, content={"email": "dev@example.com"})
        self.assertEqual(res.state, "accepted")
        self.assertEqual(res.content["tier"], "free")
        with self.assertRaises(ElicitationError):
            store.resolve("e1", "decline", now_ms=2500)

    def test_session_fsm_ttl_expiration_and_bad_submission(self):
        req = {
            "mode": "form",
            "message": "Count",
            "requestedSchema": {
                "type": "object",
                "properties": {"count": {"type": "integer", "minimum": 1, "maximum": 5}},
                "required": ["count"],
            },
        }
        store = ElicitationSessionStore(default_ttl_ms=500)
        store.register("e-exp", req, now_ms=100)
        with self.assertRaises(ElicitationError):
            store.resolve("e-exp", "accept", now_ms=1000, content={"count": 3})

        store.register("e-bad", req, now_ms=100)
        with self.assertRaises(ElicitationError):
            store.resolve("e-bad", "accept", now_ms=200, content={"count": 99})

    def test_cli_demo_and_input(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["demo"])
        self.assertTrue(data["reports"][0]["valid"])
        self.assertFalse(data["reports"][1]["valid"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "req.json"
            p.write_text(json.dumps({
                "mode": "form",
                "message": "Confirm",
                "requestedSchema": {"type": "object", "properties": {"ok": {"type": "boolean"}}},
            }), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc2 = main(["--input", str(p), "--json"])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out.getvalue())["valid"])


if __name__ == "__main__":
    unittest.main()
