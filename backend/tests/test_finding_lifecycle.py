from __future__ import annotations

import unittest
from datetime import datetime
from unittest.mock import patch

from app.services.vulnerability_engine import _finding
from app.services.finding_lifecycle import (
    assign_finding,
    acknowledge_finding,
    start_remediation,
    resolve_finding,
    accept_risk,
    mark_false_positive,
    verify_remediation,
    TRANSITIONS,
    ALLOWED_STATUSES,
)
from app.database.mongodb import findings_collection


class MockUser:
    def __init__(self, email: str):
        self.email = email
        self.roles = ["user"]


class FindingLifecycleTests(unittest.TestCase):
    def setUp(self):
        findings_collection._records = []  # type: ignore[attr-defined]

    def test_lifecycle_full_flow(self):
        finding = _finding(
            {"ip": "10.0.0.1", "scan_metadata": {}},
            {"port": 22, "service": "ssh", "version": "OpenSSH 8.0"},
            title="SSH exposure",
            category="Remote access",
            severity="High",
            cvss=6.5,
            confidence="Confirmed",
            evidence="SSH banner discovered",
            recommendation="Restrict SSH access and enforce key authentication.",
        )
        result = findings_collection.insert_one(finding)
        finding_id = result.inserted_id
        user = MockUser("admin@example.com")

        acknowledged = acknowledge_finding(finding_id, user)
        self.assertEqual(acknowledged["status"], "ACKNOWLEDGED")

        started = start_remediation(finding_id, user)
        self.assertEqual(started["status"], "IN_PROGRESS")

        resolved = resolve_finding(finding_id, "Patched service and firewall rule applied", user)
        self.assertEqual(resolved["status"], "RESOLVED")
        self.assertIsNotNone(resolved["resolved_at"])

        verified = verify_remediation(finding_id, user)
        self.assertEqual(verified["status"], "RESOLVED")
        self.assertIsNotNone(verified["verified_at"])
        self.assertTrue(any(entry["action"] == "VERIFIED" for entry in verified["audit_history"]))

    def test_accept_risk_from_acknowledged(self):
        finding = _finding(
            {"ip": "10.0.0.2", "scan_metadata": {}},
            {"port": 80, "service": "http", "version": "Apache/2.4.49"},
            title="HTTP exposure",
            category="Transport security",
            severity="Medium",
            cvss=5.3,
            confidence="Confirmed",
            evidence="HTTP listener detected",
            recommendation="Redirect HTTP to HTTPS.",
        )
        result = findings_collection.insert_one(finding)
        finding_id = result.inserted_id
        user = MockUser("security@example.com")

        acknowledged = assign_finding(finding_id, "remediation-team@example.com", "2026-08-21", user)
        self.assertEqual(acknowledged["status"], "ACKNOWLEDGED")

        accepted = accept_risk(finding_id, "Temporary operational risk accepted", user)
        self.assertEqual(accepted["status"], "ACCEPTED_RISK")
        self.assertEqual(accepted["resolved_at"][:4], "2026")

    def test_false_positive_from_open(self):
        finding = _finding(
            {"ip": "10.0.0.3", "scan_metadata": {}},
            {"port": 23, "service": "telnet", "version": ""},
            title="Telnet exposure",
            category="Cleartext protocol exposure",
            severity="High",
            cvss=7.5,
            confidence="Confirmed",
            evidence="Telnet listener detected",
            recommendation="Disable Telnet.",
        )
        result = findings_collection.insert_one(finding)
        finding_id = result.inserted_id
        user = MockUser("admin@example.com")

        false_positive = mark_false_positive(finding_id, "Verified as honeypot traffic", user)
        self.assertEqual(false_positive["status"], "FALSE_POSITIVE")
        self.assertEqual(false_positive["remediation_note"], "Verified as honeypot traffic")

    def test_invalid_state_transition(self):
        finding = _finding(
            {"ip": "10.0.0.4", "scan_metadata": {}},
            {"port": 443, "service": "https", "version": ""},
            title="HTTPS weak cipher",
            category="TLS configuration",
            severity="Medium",
            cvss=5.9,
            confidence="Confirmed",
            evidence="Weak cipher observed",
            recommendation="Disable weak ciphers.",
        )
        result = findings_collection.insert_one(finding)
        finding_id = result.inserted_id
        user = MockUser("admin@example.com")

        with self.assertRaises(ValueError):
            verify_remediation(finding_id, user)

    def test_unauthorized_action_requires_admin(self):
        from app.auth import require_roles
        from fastapi import HTTPException

        role_checker = require_roles(["admin"])
        with self.assertRaises(HTTPException) as cm:
            role_checker(current_user=MockUser("user@example.com"))
        self.assertEqual(cm.exception.status_code, 403)


if __name__ == "__main__":
    unittest.main()
