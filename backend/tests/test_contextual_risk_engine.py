import unittest

from app.services.ai_risk_engine import calculate_contextual_risk


class ContextualRiskEngineTests(unittest.TestCase):
    def test_low_severity_low_criticality(self):
        vulnerabilities = [
            {
                "ip": "10.0.0.1",
                "service": "http",
                "severity": "Low",
                "cvss": 2.4,
                "confidence": "Potential",
                "epss_score": 0.05,
                "exploit_status": "Potential",
                "vulnerability": "Basic HTTP information leakage",
                "external_intelligence": [],
            }
        ]
        assets = [{"ip": "10.0.0.1", "asset_type": "Desktop", "criticality": "Low"}]

        result = calculate_contextual_risk(vulnerabilities, assets)

        self.assertEqual(result["risk_level"], "Low")
        self.assertEqual(result["priority"], "P4")
        self.assertTrue(result["confidence"] <= 75.0)
        self.assertIn("Service HTTP is exposed", result["contributing_factors"])

    def test_high_severity_low_exposure(self):
        vulnerabilities = [
            {
                "ip": "10.0.0.2",
                "service": "ssh",
                "severity": "High",
                "cvss": 8.1,
                "confidence": "Confirmed",
                "epss_score": 0.20,
                "exploit_status": "Potential",
                "vulnerability": "Weak SSH ciphers",
                "external_intelligence": [],
            }
        ]
        assets = [{"ip": "10.0.0.2", "asset_type": "Laptop", "criticality": "Medium"}]

        result = calculate_contextual_risk(vulnerabilities, assets)

        self.assertEqual(result["risk_level"], "Medium")
        self.assertEqual(result["priority"], "P2")
        self.assertIn("Service SSH is exposed", result["contributing_factors"])

    def test_high_severity_critical_asset(self):
        vulnerabilities = [
            {
                "ip": "10.0.0.3",
                "service": "microsoft-ds",
                "severity": "High",
                "cvss": 9.1,
                "confidence": "Confirmed",
                "epss_score": 0.75,
                "exploit_status": "Known Exploited",
                "vulnerability": "SMB service with weak authentication",
                "external_intelligence": [],
            }
        ]
        assets = [{"ip": "10.0.0.3", "asset_type": "Windows Server", "criticality": "Critical"}]

        result = calculate_contextual_risk(vulnerabilities, assets)

        self.assertEqual(result["risk_level"], "Critical")
        self.assertEqual(result["priority"], "P1")
        self.assertEqual(result["recommended_sla"], "24 Hours (Emergency Patch)")

    def test_kev_vulnerability(self):
        vulnerabilities = [
            {
                "ip": "10.0.0.4",
                "service": "http",
                "severity": "High",
                "cvss": 8.0,
                "confidence": "Confirmed",
                "epss_score": 0.80,
                "exploit_status": "CISA KEV",
                "vulnerability": "Web application remote code execution",
                "external_intelligence": [
                    {"source": "CISA KEV", "kev_status": "Known Exploited"}
                ],
            }
        ]
        assets = [{"ip": "10.0.0.4", "asset_type": "Linux Server", "criticality": "High"}]

        result = calculate_contextual_risk(vulnerabilities, assets)

        self.assertEqual(result["priority"], "P1")
        self.assertIn("CISA KEV", result["explanation"])
        self.assertTrue(result["confidence"] >= 90.0)
        self.assertEqual(result["priority"], "P1")

    def test_low_confidence_detection(self):
        vulnerabilities = [
            {
                "ip": "10.0.0.5",
                "service": "https",
                "severity": "Medium",
                "cvss": 5.5,
                "confidence": "Potential",
                "epss_score": 0.15,
                "exploit_status": "Potential",
                "vulnerability": "TLS certificate expiry warning",
                "external_intelligence": [],
            }
        ]
        assets = [{"ip": "10.0.0.5", "asset_type": "Cloud Server", "criticality": "High"}]

        result = calculate_contextual_risk(vulnerabilities, assets)

        self.assertEqual(result["risk_level"], "Medium")
        self.assertEqual(result["confidence_label"], "Medium")
        self.assertIn("affected asset is critical", " ".join(result["contributing_factors"]).lower())
        self.assertNotIn("high confidence", " ".join(result["contributing_factors"]).lower())

    def test_internet_exposed_critical_asset(self):
        vulnerabilities = [
            {
                "ip": "10.0.0.6",
                "service": "http",
                "severity": "High",
                "cvss": 8.5,
                "confidence": "Confirmed",
                "epss_score": 0.95,
                "exploit_status": "Public Exploit",
                "vulnerability": "Unpatched web framework with remote code execution",
                "external_intelligence": [],
            }
        ]
        assets = [{"ip": "10.0.0.6", "asset_type": "Database Server", "criticality": "Critical"}]

        result = calculate_contextual_risk(vulnerabilities, assets)

        self.assertEqual(result["risk_level"], "Critical")
        self.assertEqual(result["priority"], "P1")
        self.assertIn("Service HTTP is exposed", result["contributing_factors"])

    def test_conflicting_factors(self):
        vulnerabilities = [
            {
                "ip": "10.0.0.7",
                "service": "ssh",
                "severity": "Critical",
                "cvss": 9.8,
                "confidence": "Potential",
                "epss_score": 0.20,
                "exploit_status": "Potential",
                "vulnerability": "Critical SSH weakness behind internal network",
                "external_intelligence": [],
            }
        ]
        assets = [{"ip": "10.0.0.7", "asset_type": "Switch / Router", "criticality": "High"}]

        result = calculate_contextual_risk(vulnerabilities, assets)

        self.assertEqual(result["risk_level"], "High")
        self.assertEqual(result["priority"], "P2")
        self.assertIn("CVSS is high", result["contributing_factors"])
