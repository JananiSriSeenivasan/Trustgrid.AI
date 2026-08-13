
from __future__ import annotations

from enum import Enum
from typing import FrozenSet


class Role(str, Enum):
    ADMIN = "ADMIN"
    SECURITY_ANALYST = "SECURITY_ANALYST"
    VIEWER = "VIEWER"


class Permission(str, Enum):
    USER_MANAGE = "user:manage"
    USER_VIEW = "user:view"
    ORG_MANAGE = "org:manage"
    ASSET_CREATE = "asset:create"
    ASSET_VIEW = "asset:view"
    ASSET_DELETE = "asset:delete"
    SCAN_RUN = "scan:run"
    SCAN_VIEW = "scan:view"
    SCAN_DELETE = "scan:delete"
    FINDING_VIEW = "finding:view"
    FINDING_TRANSITION = "finding:transition"
    FINDING_ASSIGN = "finding:assign"
    VULN_VIEW = "vuln:view"
    RISK_VIEW = "risk:view"
    RECOMMENDATION_VIEW = "recommendation:view"
    DASHBOARD_VIEW = "dashboard:view"
    REPORT_VIEW = "report:view"
    REPORT_EXPORT = "report:export"
    CHAT_USE = "chat:use"
    CHAT_VIEW = "chat:view"
    AGENT_MANAGE = "agent:manage"
    AGENT_VIEW = "agent:view"
    AUDIT_VIEW = "audit:view"


ROLE_PERMISSIONS: dict[Role, FrozenSet[Permission]] = {
    Role.ADMIN: frozenset(
        p for p in Permission
    ),
    Role.SECURITY_ANALYST: frozenset({
        Permission.USER_VIEW,
        Permission.ASSET_CREATE,
        Permission.ASSET_VIEW,
        Permission.SCAN_RUN,
        Permission.SCAN_VIEW,
        Permission.FINDING_VIEW,
        Permission.FINDING_TRANSITION,
        Permission.FINDING_ASSIGN,
        Permission.VULN_VIEW,
        Permission.RISK_VIEW,
        Permission.RECOMMENDATION_VIEW,
        Permission.DASHBOARD_VIEW,
        Permission.REPORT_VIEW,
        Permission.REPORT_EXPORT,
        Permission.CHAT_USE,
        Permission.CHAT_VIEW,
        Permission.AGENT_VIEW,
    }),
    Role.VIEWER: frozenset({
        Permission.ASSET_VIEW,
        Permission.SCAN_VIEW,
        Permission.FINDING_VIEW,
        Permission.VULN_VIEW,
        Permission.RISK_VIEW,
        Permission.RECOMMENDATION_VIEW,
        Permission.DASHBOARD_VIEW,
        Permission.REPORT_VIEW,
        Permission.CHAT_USE,
        Permission.CHAT_VIEW,
    }),
}


def role_has_permission(role: str | Role, permission: Permission) -> bool:
    try:
        r = Role(role) if isinstance(role, str) else role
    except ValueError:
        return False
    return permission in ROLE_PERMISSIONS.get(r, frozenset())


def user_has_permission(roles: list[str], permission: Permission) -> bool:
    return any(role_has_permission(r, permission) for r in roles)


def normalize_roles(roles: list[str]) -> list[str]:
    normalized: list[str] = []
    for r in roles:
        try:
            normalized.append(Role(r.upper()).value)
        except ValueError:
            continue
    if not normalized:
        normalized = [Role.VIEWER.value]
    seen: set[str] = set()
    deduped: list[str] = []
    for r in normalized:
        if r not in seen:
            seen.add(r)
            deduped.append(r)
    return deduped
