import os
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from passlib.context import CryptContext
from pydantic import ValidationError
import jwt
from jwt import PyJWTError

from app.auth import get_current_user
from app.config import settings
from app.database.mongodb import agents_collection, agent_scan_collection
from app.models.agent import (
    AgentAuthRequest,
    AgentAuthResponse,
    AgentHeartbeatRequest,
    AgentHeartbeatResponse,
    AgentRegistrationResponse,
    AgentRegisterRequest,
    AgentScanQueueRequest,
    AgentScanResultRequest,
    AgentScanStatusRequest,
)
from app.models.user import UserInDB
from app.services.network_scanner import scan_network, scan_metadata, validate_target, VALID_MODES

router = APIRouter(prefix="/agent", tags=["Agent Management"])

pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/agent/authenticate")

AGENT_ROLE = "agent"


def _hash_secret(secret: str) -> str:
    return pwd_context.hash(secret)


def _verify_secret(secret: str, hashed_secret: str) -> bool:
    return pwd_context.verify(secret, hashed_secret)


def _build_agent_document(agent_id: str, payload: AgentRegisterRequest, secret: str) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    return {
        "agent_id": agent_id,
        "agent_name": payload.agent_name,
        "hostname": payload.hostname,
        "version": payload.version,
        "description": payload.description,
        "hashed_secret": _hash_secret(secret),
        "status": "registered",
        "roles": [AGENT_ROLE],
        "registered_at": now,
        "last_seen": now,
        "updated_at": now,
    }


def _get_agent_by_id(agent_id: str) -> dict[str, Any] | None:
    return agents_collection.find_one({"agent_id": agent_id, "roles": AGENT_ROLE})


def _validate_registration_key(registration_key: str | None) -> None:
    if not settings.AGENT_REGISTRATION_KEY or registration_key != settings.AGENT_REGISTRATION_KEY:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid agent registration key")


def _get_current_agent(token: str = Depends(oauth2_scheme)) -> dict[str, Any]:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate agent credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
        agent_id = payload.get("agent_id")
        if not agent_id:
            raise ValueError("Invalid token payload")
    except (PyJWTError, ValidationError, ValueError):
        raise credentials_exception
    agent = _get_agent_by_id(agent_id)
    if not agent:
        raise credentials_exception
    return agent


@router.post("/register", response_model=AgentRegistrationResponse)
def register_agent(
    payload: AgentRegisterRequest,
    registration_key: str | None = Header(default=None, alias="X-Agent-Registration-Key"),
):
    _validate_registration_key(registration_key)
    existing = agents_collection.find_one({"agent_name": payload.agent_name})
    if existing:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Agent already registered")

    agent_id = f"agent_{payload.agent_name}_{int(datetime.now(timezone.utc).timestamp())}"
    agent_secret = os.urandom(32).hex()
    document = _build_agent_document(agent_id, payload, agent_secret)
    agents_collection.insert_one(document)
    return AgentRegistrationResponse(agent_id=agent_id, agent_secret=agent_secret, expires_in=3600)


@router.post("/authenticate", response_model=AgentAuthResponse)
def authenticate_agent(payload: AgentAuthRequest):
    agent = _get_agent_by_id(payload.agent_id)
    if not agent or not _verify_secret(payload.agent_secret, agent["hashed_secret"]):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid agent credentials")

    access_token_expires = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    expire = datetime.now(timezone.utc) + access_token_expires
    token_payload = {
        "sub": agent["agent_id"],
        "agent_id": agent["agent_id"],
        "agent_name": agent["agent_name"],
        "version": agent["version"],
        "hostname": agent["hostname"],
        "roles": agent.get("roles", [AGENT_ROLE]),
        "exp": int(expire.timestamp()),
    }
    encoded_jwt = jwt.encode(token_payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    agents_collection.update_one({"agent_id": payload.agent_id}, {"$set": {"last_seen": datetime.now(timezone.utc), "status": "authenticated", "updated_at": datetime.now(timezone.utc)}})
    return AgentAuthResponse(access_token=encoded_jwt, expires_in=int(access_token_expires.total_seconds()))


@router.post("/heartbeat", response_model=AgentHeartbeatResponse)
def agent_heartbeat(payload: AgentHeartbeatRequest, agent: dict[str, Any] = Depends(_get_current_agent)):
    agents_collection.update_one({"agent_id": agent["agent_id"]}, {"$set": {"last_seen": datetime.now(timezone.utc), "version": payload.version, "hostname": payload.hostname, "updated_at": datetime.now(timezone.utc)}})
    return AgentHeartbeatResponse(status="ok", agent_id=agent["agent_id"], last_seen=datetime.now(timezone.utc))


@router.post("/scan/request")
def queue_scan_request(payload: AgentScanQueueRequest, current_user: UserInDB = Depends(get_current_user)):
    agent = _get_agent_by_id(payload.agent_id)
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")
    validate_target(payload.target)
    if payload.mode not in VALID_MODES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid mode")
    if payload.mode == "live" and not payload.authorized:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Live scans must be authorized")

    request_id = f"scan_{payload.agent_id}_{uuid4().hex}"
    now = datetime.now(timezone.utc)
    document = {
        "request_id": request_id,
        "agent_id": payload.agent_id,
        "target": payload.target,
        "mode": payload.mode,
        "authorized": payload.authorized,
        "requested_by": current_user.email,
        "status": "queued",
        "created_at": now,
        "updated_at": now,
    }
    agent_scan_collection.insert_one(document)
    return {"request_id": request_id, "status": "queued", "agent_id": payload.agent_id}


@router.get("/scan/pending")
def get_pending_scan(agent: dict[str, Any] = Depends(_get_current_agent)):
    request = agent_scan_collection.find_one({"agent_id": agent["agent_id"], "status": "queued"}, sort=[("created_at", 1)])
    if not request:
        return {"request_id": None}
    return {
        "request_id": request["request_id"],
        "agent_id": request["agent_id"],
        "target": request["target"],
        "mode": request["mode"],
        "authorized": request["authorized"],
        "requested_by": request.get("requested_by"),
        "status": request["status"],
        "created_at": request["created_at"],
        "updated_at": request["updated_at"],
    }


@router.post("/scan/status")
def update_scan_status(payload: AgentScanStatusRequest, agent: dict[str, Any] = Depends(_get_current_agent)):
    request = agent_scan_collection.find_one({"request_id": payload.request_id, "agent_id": agent["agent_id"]})
    if not request:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan request not found")
    if payload.status not in {"queued", "running", "completed", "failed"}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid scan status")
    agent_scan_collection.update_one({"request_id": payload.request_id}, {"$set": {"status": payload.status, "updated_at": datetime.now(timezone.utc)}})
    return {"request_id": payload.request_id, "status": payload.status}


@router.post("/scan/result")
def upload_scan_result(payload: AgentScanResultRequest, agent: dict[str, Any] = Depends(_get_current_agent)):
    request = agent_scan_collection.find_one({"request_id": payload.request_id, "agent_id": agent["agent_id"]})
    if not request:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan request not found")
    if payload.status not in {"completed", "failed"}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid scan result status")
    document = {
        "status": payload.status,
        "result": payload.result,
        "scan_metadata": scan_metadata(payload.result),
        "error_message": payload.error_message,
        "updated_at": datetime.now(timezone.utc),
    }
    agent_scan_collection.update_one({"request_id": payload.request_id}, {"$set": document})
    return {"request_id": payload.request_id, "status": payload.status}
