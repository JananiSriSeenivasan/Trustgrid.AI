from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.auth import require_roles
from app.database.mongodb import findings_collection

ALLOWED_STATUSES = {
    "OPEN",
    "ACKNOWLEDGED",
    "IN_PROGRESS",
    "RESOLVED",
    "ACCEPTED_RISK",
    "FALSE_POSITIVE",
}

TRANSITIONS = {
    "OPEN": {"ACKNOWLEDGED", "IN_PROGRESS", "FALSE_POSITIVE", "ACCEPTED_RISK"},
    "ACKNOWLEDGED": {"IN_PROGRESS", "RESOLVED", "ACCEPTED_RISK", "FALSE_POSITIVE"},
    "IN_PROGRESS": {"RESOLVED", "ACCEPTED_RISK", "FALSE_POSITIVE"},
    "RESOLVED": {"VERIFIED"},
    "ACCEPTED_RISK": set(),
    "FALSE_POSITIVE": set(),
}

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _match_finding_key(finding: dict[str, Any]) -> dict[str, Any]:
    return {
        "ip": finding.get("ip"),
        "port": finding.get("port"),
        "service": finding.get("service"),
        "vulnerability": finding.get("vulnerability"),
        "cve": finding.get("cve"),
    }


def correlate_or_create_findings(new_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    correlated: list[dict[str, Any]] = []
    for new_finding in new_findings:
        query = {**_match_finding_key(new_finding), "status": {"$ne": "FALSE_POSITIVE"}}
        existing = findings_collection.find_one(query, sort=[("updated_at", -1)])
        if existing:
            if existing["status"] in {"RESOLVED", "ACCEPTED_RISK", "FALSE_POSITIVE"}:
                reopened = {**existing}
                reopened["status"] = "OPEN"
                reopened["assigned_to"] = None
                reopened["due_date"] = None
                reopened["remediation_note"] = None
                reopened["resolved_at"] = None
                reopened["verified_at"] = None
                reopened["updated_at"] = _now()
                reopened["audit_history"] = existing.get("audit_history", []) + [
                    {
                        "timestamp": _now(),
                        "action": "REOPENED",
                        "reason": "Detected again in a later scan",
                        "reference_id": str(existing.get("_id")),
                    }
                ]
                findings_collection.insert_one(reopened)
                reopened["_id"] = str(reopened.get("_id"))
                correlated.append(reopened)
            else:
                existing = {**existing, "updated_at": _now(), "evidence": new_finding.get("evidence", existing.get("evidence"))}
                existing["audit_history"].append({
                    "timestamp": _now(),
                    "action": "CORRELATED",
                    "reason": "Later scan matched existing open finding",
                })
                update_fields = {k: v for k, v in existing.items() if k != "_id"}
                findings_collection.update_one({"_id": existing.get("_id")}, {"$set": update_fields})
                existing["_id"] = str(existing.get("_id"))
                correlated.append(existing)
        else:
            result = findings_collection.insert_one(new_finding)
            persisted = {**new_finding, "_id": str(result.inserted_id)}
            correlated.append(persisted)
    return correlated


def _perform_transition(finding_id: Any, new_status: str, user: Any, **updates: Any) -> dict[str, Any]:
    if new_status not in ALLOWED_STATUSES and new_status != "VERIFIED":
        raise ValueError(f"Unsupported status: {new_status}")

    existing = findings_collection.find_one({"_id": finding_id})
    if not existing:
        raise ValueError("Finding not found")

    current = existing.get("status", "OPEN")
    if new_status == "VERIFIED":
        if current != "RESOLVED":
            raise ValueError("Only RESOLVED findings may be verified")
        existing["verified_at"] = _now()
    else:
        allowed = TRANSITIONS.get(current, set())
        if new_status not in allowed:
            raise ValueError(f"Invalid transition from {current} to {new_status}")
        existing["status"] = new_status
        if new_status == "RESOLVED":
            existing["resolved_at"] = _now()
        if new_status == "ACCEPTED_RISK":
            existing["resolved_at"] = _now()
    existing["updated_at"] = _now()
    existing["assigned_to"] = updates.get("assigned_to", existing.get("assigned_to"))
    existing["due_date"] = updates.get("due_date", existing.get("due_date"))
    existing["remediation_note"] = updates.get("remediation_note", existing.get("remediation_note"))
    existing["audit_history"].append({
        "timestamp": _now(),
        "action": new_status,
        "user": getattr(user, "email", str(user)),
        "details": updates.get("audit_note") or f"Transitioned to {new_status}",
    })
    update_fields = {k: v for k, v in existing.items() if k != "_id"}
    findings_collection.update_one({"_id": finding_id}, {"$set": update_fields})
    return existing


def assign_finding(finding_id: Any, assignee: str, due_date: str, user: Any) -> dict[str, Any]:
    return _perform_transition(
        finding_id,
        "ACKNOWLEDGED",
        user,
        assigned_to=assignee,
        due_date=due_date,
        audit_note=f"Assigned to {assignee}"
    )


def acknowledge_finding(finding_id: Any, user: Any) -> dict[str, Any]:
    return _perform_transition(finding_id, "ACKNOWLEDGED", user)


def start_remediation(finding_id: Any, user: Any) -> dict[str, Any]:
    return _perform_transition(finding_id, "IN_PROGRESS", user)


def resolve_finding(finding_id: Any, remediation_note: str, user: Any) -> dict[str, Any]:
    return _perform_transition(finding_id, "RESOLVED", user, remediation_note=remediation_note)


def accept_risk(finding_id: Any, remediation_note: str, user: Any) -> dict[str, Any]:
    return _perform_transition(finding_id, "ACCEPTED_RISK", user, remediation_note=remediation_note)


def mark_false_positive(finding_id: Any, remediation_note: str, user: Any) -> dict[str, Any]:
    return _perform_transition(finding_id, "FALSE_POSITIVE", user, remediation_note=remediation_note)


def verify_remediation(finding_id: Any, user: Any) -> dict[str, Any]:
    return _perform_transition(finding_id, "VERIFIED", user)