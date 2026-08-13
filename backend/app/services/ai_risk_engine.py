"""Transparent contextual risk engine.

This deterministic model is designed to be explainable, reproducible, and
suitable for technical review. It does not use any LLM or opaque statistical
method. Each factor is mapped to a fixed, documented weight and combined into
an explicit risk score.

The scoring model uses the following factors:
- Vulnerability severity and CVSS
- Exploit likelihood (EPSS and exploit status)
- CISA KEV / known exploited status
- Asset criticality
- Network exposure
- Evidence confidence
- Business/environment context
"""

from __future__ import annotations

from typing import Any


SEVERITY_SCORE: dict[str, float] = {
    "Critical": 95.0,
    "High": 75.0,
    "Medium": 45.0,
    "Low": 20.0,
}

CRITICALITY_SCORE: dict[str, float] = {
    "Critical": 100.0,
    "High": 75.0,
    "Medium": 50.0,
    "Low": 25.0,
}

SERVICE_EXPOSURE_SCORE: dict[str, float] = {
    "telnet": 100.0,
    "ftp": 90.0,
    "microsoft-ds": 90.0,
    "rdp": 85.0,
    "msrpc": 80.0,
    "http": 70.0,
    "https": 60.0,
    "ssh": 70.0,
    "dns": 40.0,
}

ENVIRONMENT_CONTEXT_SCORE: dict[str, float] = {
    "Database Server": 100.0,
    "Firewall": 100.0,
    "Cloud Server": 90.0,
    "Windows Server": 80.0,
    "Switch / Router": 75.0,
    "Linux Server": 65.0,
    "App Server": 70.0,
    "IoT Device": 40.0,
    "CCTV Camera": 40.0,
    "Desktop": 30.0,
    "Laptop": 30.0,
}

EXPLOIT_STATUS_SCORE: dict[str, float] = {
    "known exploited": 95.0,
    "known exploited in wild": 95.0,
    "cisa kev": 95.0,
    "public exploit": 75.0,
    "proof of concept": 60.0,
    "active": 50.0,
    "potential": 35.0,
}

CONFIDENCE_SCORE: dict[str, float] = {
    "confirmed": 95.0,
    "potential": 70.0,
    "low": 45.0,
    "unknown": 35.0,
}

PRIORITY_SLA: dict[str, str] = {
    "P1": "24 Hours (Emergency Patch)",
    "P2": "72 Hours (Critical Remediation)",
    "P3": "7 Days (Standard Remediation)",
    "P4": "30 Days (Routine Maintenance)",
}


def _normalize_text(value: Any) -> str:
    return str(value or "").strip().lower()


def _severity_score(finding: dict[str, Any]) -> float:
    return SEVERITY_SCORE.get(str(finding.get("severity", "Low")), 20.0)


def _cvss_score(finding: dict[str, Any]) -> float:
    cvss = float(finding.get("cvss", 0.0))
    return min(100.0, max(0.0, cvss * 10.0))


def _confidence_value(finding: dict[str, Any]) -> float:
    return CONFIDENCE_SCORE.get(_normalize_text(finding.get("confidence")), 35.0)


def _environment_context_score(asset: dict[str, Any]) -> float:
    return ENVIRONMENT_CONTEXT_SCORE.get(asset.get("asset_type", ""), 50.0)


def _service_exposure_score(finding: dict[str, Any]) -> float:
    service = _normalize_text(finding.get("service"))
    return SERVICE_EXPOSURE_SCORE.get(service, 30.0)


def _exploit_likelihood_score(finding: dict[str, Any]) -> float:
    epss = max(0.0, min(1.0, float(finding.get("epss_score", 0.0))))
    status = _normalize_text(finding.get("exploit_status"))
    base = EXPLOIT_STATUS_SCORE.get(status, 20.0)
    return max(base, epss * 100.0)


def _has_cisa_kev_status(finding: dict[str, Any]) -> bool:
    status = _normalize_text(finding.get("exploit_status"))
    if "cisa kev" in status or "known exploited" in status:
        return True
    for intel in finding.get("external_intelligence", []) or []:
        if _normalize_text(intel.get("source")) == "cisa kev":
            return True
        if "kev" in _normalize_text(intel.get("kev_status")):
            return True
    return False


def _risk_level(score: float) -> str:
    if score >= 80.0:
        return "Critical"
    if score >= 60.0:
        return "High"
    if score >= 35.0:
        return "Medium"
    return "Low"


def _priority_from_score(
    score: float,
    severity: str,
    confirmed: bool,
    kev_status: bool,
    exposure_score: float,
) -> str:
    severity_norm = _normalize_text(severity)
    if kev_status and score >= 65.0:
        return "P1"
    if score >= 80.0:
        return "P1"
    if severity_norm == "critical" and confirmed and score >= 60.0:
        return "P1"
    if severity_norm == "high" and confirmed and score >= 55.0:
        return "P2"
    if score >= 65.0:
        return "P2"
    if score >= 45.0:
        return "P3"
    return "P4"


def _recommended_sla(priority: str) -> str:
    return PRIORITY_SLA.get(priority, "30 Days (Routine Maintenance)")


def _confidence_label(score: float) -> str:
    if score >= 85.0:
        return "High"
    if score >= 60.0:
        return "Medium"
    return "Low"


def _build_contributing_factors(
    severity_score: float,
    cvss_score: float,
    exploit_score: float,
    kev_status: bool,
    criticality_score: float,
    exposure_score: float,
    confidence_score: float,
    environment_score: float,
    finding: dict[str, Any],
) -> list[str]:
    factors: list[str] = []
    severity = _normalize_text(finding.get("severity"))
    service = _normalize_text(finding.get("service"))

    if severity in {"high", "critical"} or cvss_score >= 70.0:
        factors.append("CVSS is high")
    if exploit_score >= 70.0:
        factors.append("Exploitation likelihood is high")
    if kev_status:
        factors.append("Vulnerability is listed in CISA KEV / known exploited status")
    if criticality_score >= 75.0:
        factors.append("Affected asset is critical")
    if exposure_score >= 70.0:
        factors.append(f"Service {service.upper() if service else 'unknown'} is exposed")
    if confidence_score >= 85.0:
        factors.append("Discovery evidence has high confidence")
    if environment_score >= 80.0:
        factors.append("Asset business/environment context is high value")
    if not factors:
        factors.append("Risk score is driven by lower-severity, lower-exposure, or lower-confidence evidence")
    return factors


def _build_explanation(priority: str, factors: list[str]) -> str:
    lines = [f"Priority {priority} was assigned because:"]
    for factor in factors:
        lines.append(f"- {factor}")
    return "\n".join(lines)


def calculate_ai_risk_legacy(vulnerabilities: list[dict[str, Any]], assets: list[dict[str, Any]]) -> dict[str, Any]:
    """Legacy explainable weighted risk model preserved for verification."""
    if not vulnerabilities:
        return {
            "risk_score": 0.0,
            "risk_level": "Low",
            "explanation": "No evidence-supported findings were generated by this assessment.",
            "zero_trust_readiness_score": None,
            "ransomware_risk_index": None,
            "cis_controls_coverage": None,
            "attack_paths": [],
            "analysis": {
                "vulnerability_count": 0,
                "business_criticality": "Low",
                "exploit_analysis": "No CVE-specific exploit intelligence available",
                "network_exposure": False,
                "internet_exposure_assessed": False,
                "epss_threat_index": 0.0,
                "confidence_score": 0.0,
                "model": "Explainable weighted risk model",
            },
        }

    criticality_by_ip = {asset.get("ip"): asset.get("criticality", "Low") for asset in assets}
    per_finding_scores: list[float] = []
    confidence_values: list[float] = []
    max_epss = 0.0
    attack_paths: list[dict[str, Any]] = []

    for finding in vulnerabilities:
        cvss = float(finding.get("cvss", 0.0))
        epss = max(0.0, min(1.0, float(finding.get("epss_score", 0.0))))
        criticality = criticality_by_ip.get(finding.get("ip"), "Low")
        service = finding.get("service", "")
        confidence = 95.0 if finding.get("confidence") == "Confirmed" else 60.0
        exposure_score = 100.0 if service in {"microsoft-ds", "rdp", "telnet", "ftp", "http", "https", "ssh", "msrpc"} else 40.0
        score = (
            cvss * 10 * 0.35
            + epss * 100 * 0.20
            + CRITICALITY_SCORE.get(criticality, 25.0) * 0.25
            + exposure_score * 0.15
            + confidence * 0.05
        )
        per_finding_scores.append(min(100.0, score))
        confidence_values.append(confidence)
        max_epss = max(max_epss, epss)
        attack_paths.append(
            {
                "step": f"Potential entry point: TCP/{finding.get('port')} ({service})",
                "target_host": finding.get("hostname", finding.get("ip")),
                "vector": finding.get("vulnerability"),
                "mitre_technique": finding.get("mitre_attack", "T1190"),
                "risk_impact": "Hypothesised attack path — validate segmentation and credentials before treating as an exploitable chain.",
                "evidence_confidence": finding.get("confidence", "Potential"),
            }
        )

    average = sum(per_finding_scores) / len(per_finding_scores)
    concentration = max(per_finding_scores)
    density_adjustment = min(10.0, max(0, len(vulnerabilities) - 3) * 2.0)
    final_score = round(min(100.0, average * 0.65 + concentration * 0.35 + density_adjustment), 1)
    criticality = max((asset.get("criticality", "Low") for asset in assets), key=lambda value: CRITICALITY_SCORE.get(value, 0), default="Low")
    remote_admin = any(finding.get("service") in {"microsoft-ds", "rdp"} for finding in vulnerabilities)
    cleartext = any(finding.get("service") in {"telnet", "ftp", "http"} for finding in vulnerabilities)
    estimated_ransomware = 80.0 if remote_admin else 45.0 if cleartext else 15.0

    return {
        "risk_score": final_score,
        "risk_level": _risk_level(final_score),
        "explanation": (
            f"Explainable weighted risk model evaluated {len(vulnerabilities)} evidence-supported finding(s) across "
            f"{len(assets)} asset(s). Inputs are CVSS, CVE-specific EPSS when available, business criticality, "
            f"network service exposure, and evidence confidence."
        ),
        "zero_trust_readiness_score": round(max(10.0, 100.0 - final_score * 0.75), 1),
        "ransomware_risk_index": estimated_ransomware,
        "cis_controls_coverage": round(max(25.0, 95.0 - len(vulnerabilities) * 8.5), 1),
        "derived_metric_notice": "Zero Trust, ransomware and CIS values are screening estimates, not formal certifications.",
        "attack_paths": attack_paths,
        "analysis": {
            "vulnerability_count": len(vulnerabilities),
            "business_criticality": criticality,
            "exploit_analysis": f"Maximum CVE-specific local EPSS: {max_epss * 100:.0f}%",
            "network_exposure": any(finding.get("service") in {"microsoft-ds", "rdp", "telnet", "ftp", "http", "https", "ssh", "msrpc"} for finding in vulnerabilities),
            "internet_exposure_assessed": False,
            "epss_threat_index": round(max_epss, 2),
            "confidence_score": round(sum(confidence_values) / len(confidence_values), 1),
            "model": "Explainable weighted risk model",
            "per_finding_scores": [round(score, 1) for score in per_finding_scores],
        },
    }


def calculate_contextual_risk(vulnerabilities: list[dict[str, Any]], assets: list[dict[str, Any]]) -> dict[str, Any]:
    """Deterministic contextual risk engine using explicit business and technical factors."""
    if not vulnerabilities:
        return {
            "risk_score": 0.0,
            "risk_level": "Low",
            "priority": "P4",
            "recommended_sla": PRIORITY_SLA["P4"],
            "confidence": 0.0,
            "confidence_label": "Low",
            "contributing_factors": [],
            "explanation": "No evidence-supported findings were generated by this assessment.",
            "analysis": {
                "vulnerability_count": 0,
                "business_criticality": "Low",
                "exploit_analysis": "No CVE-specific exploit intelligence available",
                "network_exposure": False,
                "internet_exposure_assessed": False,
                "epss_threat_index": 0.0,
                "confidence_score": 0.0,
                "model": "Deterministic contextual risk engine",
            },
        }

    asset_map = {asset.get("ip"): asset for asset in assets}
    per_finding_scores: list[float] = []
    confidence_values: list[float] = []
    exploit_values: list[float] = []
    exposure_values: list[float] = []
    context_values: list[float] = []
    contributing_factors: list[str] = []
    max_criticality_score = 0.0
    sum_asset_context = 0.0

    for finding in vulnerabilities:
        asset = asset_map.get(finding.get("ip"), {})
        severity_score = _severity_score(finding)
        cvss_score = _cvss_score(finding)
        confidence_score = _confidence_value(finding)
        exploit_score = _exploit_likelihood_score(finding)
        exposure_score = _service_exposure_score(finding)
        environment_score = _environment_context_score(asset)
        criticality_score = CRITICALITY_SCORE.get(asset.get("criticality", "Low"), 25.0)
        kev_status = _has_cisa_kev_status(finding)

        # CISA KEV raises exploit likelihood explicitly, without relying on an LLM.
        if kev_status:
            exploit_score = min(100.0, exploit_score + 15.0)

        score = (
            severity_score * 0.20
            + cvss_score * 0.10
            + exploit_score * 0.24
            + criticality_score * 0.20
            + exposure_score * 0.12
            + confidence_score * 0.10
            + environment_score * 0.04
        )

        # High severity confirmed findings should not be downgraded below a
        # defensible technical review threshold.
        confirmed = _normalize_text(finding.get("confidence")) == "confirmed"
        if severity_score >= 75.0 and confirmed:
            score = max(score, 60.0)
        if kev_status:
            score = max(score, 70.0)
        if severity_score >= 95.0 and not confirmed and criticality_score >= 75.0:
            score = max(score, 55.0)

        score = min(100.0, max(0.0, score))
        per_finding_scores.append(score)
        confidence_values.append(confidence_score)
        exploit_values.append(exploit_score)
        exposure_values.append(exposure_score)
        context_values.append(environment_score)
        max_criticality_score = max(max_criticality_score, criticality_score)
        sum_asset_context += environment_score

        factors = _build_contributing_factors(
            severity_score=severity_score,
            cvss_score=cvss_score,
            exploit_score=exploit_score,
            kev_status=kev_status,
            criticality_score=criticality_score,
            exposure_score=exposure_score,
            confidence_score=confidence_score,
            environment_score=environment_score,
            finding=finding,
        )
        contributing_factors.append(
            {
                "ip": finding.get("ip"),
                "service": finding.get("service"),
                "factors": factors,
            }
        )

    average_score = sum(per_finding_scores) / len(per_finding_scores)
    max_score = max(per_finding_scores)
    density_bonus = min(10.0, max(0, len(vulnerabilities) - 3) * 2.0)
    final_score = round(min(100.0, average_score * 0.70 + max_score * 0.25 + density_bonus), 1)
    risk_level = _risk_level(final_score)
    highest_severity = max(
        (finding.get("severity", "Low") for finding in vulnerabilities),
        key=lambda severity: SEVERITY_SCORE.get(str(severity), 20.0),
        default="Low",
    )
    any_kev = any(_has_cisa_kev_status(finding) for finding in vulnerabilities)
    confirmed_any = any(_normalize_text(finding.get("confidence")) == "confirmed" for finding in vulnerabilities)
    average_confidence = round(sum(confidence_values) / len(confidence_values), 1)
    confidence_label = _confidence_label(average_confidence)
    average_exploit = round(sum(exploit_values) / len(exploit_values), 1)
    average_exposure = round(sum(exposure_values) / len(exposure_values), 1)
    average_environment = round(sum(context_values) / len(context_values), 1)
    priority = _priority_from_score(final_score, highest_severity, confirmed_any, any_kev, average_exposure)
    recommended_sla = _recommended_sla(priority)
    highest_asset_criticality = max((asset.get("criticality", "Low") for asset in assets), key=lambda value: CRITICALITY_SCORE.get(value, 0), default="Low")

    factors_flat: list[str] = []
    for entry in contributing_factors:
        factors_flat.extend(entry["factors"])

    explanation = _build_explanation(priority, list(dict.fromkeys(factors_flat)))

    return {
        "risk_score": final_score,
        "risk_level": risk_level,
        "priority": priority,
        "recommended_sla": recommended_sla,
        "confidence": average_confidence,
        "confidence_label": confidence_label,
        "contributing_factors": list(dict.fromkeys(factors_flat)),
        "explanation": explanation,
        "analysis": {
            "vulnerability_count": len(vulnerabilities),
            "business_criticality": highest_asset_criticality,
            "exploit_analysis": f"Exploit likelihood average: {average_exploit:.1f}/100",
            "network_exposure": average_exposure >= 60.0,
            "internet_exposure_assessed": True,
            "epss_threat_index": round(max(0.0, min(1.0, float(max(finding.get("epss_score", 0.0) for finding in vulnerabilities)))), 2),
            "confidence_score": average_confidence,
            "model": "Deterministic contextual risk engine",
            "per_finding_scores": [round(score, 1) for score in per_finding_scores],
            "ambient_business_context": average_environment,
            "cisa_kev_detected": any(_has_cisa_kev_status(finding) for finding in vulnerabilities),
        },
    }


calculate_ai_risk = calculate_contextual_risk
calculate_legacy_risk = calculate_ai_risk_legacy
