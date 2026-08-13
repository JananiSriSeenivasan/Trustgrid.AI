"""Small, versioned local threat-intelligence snapshot.

It enriches only findings that already carry a specific CVE.  It must not turn
an open port into an arbitrary CVE assignment.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, List

from app.services.intel_registry import provider_registry

LOGGER = logging.getLogger("threat_intelligence")

LOCAL_CVE_SNAPSHOT = {
    "CVE-2021-41773": {
        "mitre_attack": "T1190",
        "attack_name": "Exploit Public-Facing Application",
        "exploit_status": "Version-correlated; configuration validation required",
        "epss_score": 0.89,
        "cwe": "CWE-22",
        "source": "Local curated snapshot — refresh before production use",
    },
}

# Compatibility export for the existing assistant/recommendation modules. New
# code should use CVE-keyed LOCAL_CVE_SNAPSHOT rather than service-to-CVE maps.
THREAT_DATABASE: dict[str, dict[str, Any]] = {}


def enrich_with_threat_intelligence(vulnerabilities: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Add local and external threat intelligence while preserving evidence and uncertainty."""
    enriched: list[dict[str, Any]] = []
    for vulnerability in vulnerabilities:
        cve = vulnerability.get("cve")
        local_intel = LOCAL_CVE_SNAPSHOT.get(cve, {}) if cve else {}
        external_intel = []
        try:
            external_intel = provider_registry.enrich(
                vulnerability.get("service", ""),
                vulnerability.get("service", ""),
                vulnerability.get("detected_version", ""),
            )
        except Exception as exc:
            LOGGER.warning("External vulnerability intelligence unavailable: %s", exc)
            external_intel = []

        enriched.append(
            {
                **vulnerability,
                "mitre_attack": local_intel.get("mitre_attack", vulnerability.get("mitre_attack", "T1190")),
                "attack_name": local_intel.get("attack_name", vulnerability.get("attack_name", "Network Exposure")),
                "exploit_status": local_intel.get("exploit_status", vulnerability.get("exploit_status", "Assessment required")),
                "epss_score": local_intel.get("epss_score", vulnerability.get("epss_score", 0.0)),
                "cwe": local_intel.get("cwe", vulnerability.get("cwe")),
                "threat_intelligence_source": local_intel.get("source", "No CVE-specific local intelligence available"),
                "external_intelligence": external_intel,
                "intel_provenance": {
                    "providers": list({item.get("source") for item in external_intel if item.get("source")} ),
                    "retrieved_at": datetime.now(timezone.utc).isoformat() + "Z",
                } if external_intel else None,
            }
        )
    return enriched
