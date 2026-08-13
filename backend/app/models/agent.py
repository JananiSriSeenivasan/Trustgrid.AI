from datetime import datetime
from typing import Any, List, Optional

from pydantic import BaseModel, Field


class AgentRegisterRequest(BaseModel):
    agent_name: str
    hostname: str
    version: str
    description: Optional[str] = None


class AgentRegistrationResponse(BaseModel):
    agent_id: str
    agent_secret: str
    expires_in: int


class AgentAuthRequest(BaseModel):
    agent_id: str
    agent_secret: str


class AgentAuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class AgentHeartbeatRequest(BaseModel):
    version: str
    hostname: str


class AgentHeartbeatResponse(BaseModel):
    status: str
    agent_id: str
    last_seen: datetime


class AgentScanQueueRequest(BaseModel):
    agent_id: str
    target: str
    mode: str = "demo"
    authorized: bool = False
    requested_by: Optional[str] = None


class AgentScanRequest(BaseModel):
    request_id: str
    agent_id: str
    target: str
    mode: str
    authorized: bool
    requested_by: Optional[str] = None
    status: str
    created_at: datetime
    updated_at: datetime


class AgentScanStatusRequest(BaseModel):
    request_id: str
    status: str
    message: Optional[str] = None


class AgentScanResultRequest(BaseModel):
    request_id: str
    status: str
    result: list[dict[str, Any]]
    error_message: Optional[str] = None


class AgentTokenPayload(BaseModel):
    sub: str
    agent_id: str
    agent_name: str
    version: str
    hostname: str
    roles: List[str] = Field(default_factory=lambda: ["agent"])
    exp: int


class AgentInDB(BaseModel):
    agent_id: str
    agent_name: str
    hostname: str
    version: str
    hashed_secret: str
    status: str
    registered_at: datetime
    last_seen: Optional[datetime] = None
    updated_at: Optional[datetime] = None
