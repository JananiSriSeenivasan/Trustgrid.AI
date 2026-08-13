from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, status
from bson import ObjectId

from app.auth import get_current_user, require_roles
from app.database.mongodb import findings_collection
from app.services.finding_lifecycle import (
    assign_finding,
    acknowledge_finding,
    start_remediation,
    resolve_finding,
    accept_risk,
    mark_false_positive,
    verify_remediation,
)

router = APIRouter(prefix="/finding", tags=["Finding Lifecycle"], dependencies=[Depends(get_current_user)])


def _ensure_object_id(value: str):
    return ObjectId(value) if ObjectId.is_valid(value) else value


@router.get("/")
def list_findings():
    findings = []
    for finding in findings_collection.find():
        finding["_id"] = str(finding.get("_id"))
        findings.append(finding)
    return {"total_findings": len(findings), "findings": findings}


@router.post("/{finding_id}/assign")
def api_assign_finding(finding_id: str, assignee: str, due_date: str, current_user=Depends(require_roles(["admin", "security"]))):
    try:
        result = assign_finding(_ensure_object_id(finding_id), assignee, due_date, current_user)
        result["_id"] = str(result.get("_id"))
        return result
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.post("/{finding_id}/acknowledge")
def api_acknowledge_finding(finding_id: str, current_user=Depends(require_roles(["admin", "security"]))):
    try:
        result = acknowledge_finding(_ensure_object_id(finding_id), current_user)
        result["_id"] = str(result.get("_id"))
        return result
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.post("/{finding_id}/start")
def api_start_remediation(finding_id: str, current_user=Depends(require_roles(["admin", "security"]))):
    try:
        result = start_remediation(_ensure_object_id(finding_id), current_user)
        result["_id"] = str(result.get("_id"))
        return result
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.post("/{finding_id}/resolve")
def api_resolve_finding(finding_id: str, remediation_note: str, current_user=Depends(require_roles(["admin", "security"]))):
    try:
        result = resolve_finding(_ensure_object_id(finding_id), remediation_note, current_user)
        result["_id"] = str(result.get("_id"))
        return result
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.post("/{finding_id}/accept-risk")
def api_accept_risk(finding_id: str, remediation_note: str, current_user=Depends(require_roles(["admin", "security"]))):
    try:
        result = accept_risk(_ensure_object_id(finding_id), remediation_note, current_user)
        result["_id"] = str(result.get("_id"))
        return result
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.post("/{finding_id}/false-positive")
def api_mark_false_positive(finding_id: str, remediation_note: str, current_user=Depends(require_roles(["admin", "security"]))):
    try:
        result = mark_false_positive(_ensure_object_id(finding_id), remediation_note, current_user)
        result["_id"] = str(result.get("_id"))
        return result
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.post("/{finding_id}/verify")
def api_verify_remediation(finding_id: str, current_user=Depends(require_roles(["admin", "security"]))):
    try:
        result = verify_remediation(_ensure_object_id(finding_id), current_user)
        result["_id"] = str(result.get("_id"))
        return result
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
