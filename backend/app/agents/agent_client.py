import hashlib
import hmac
import os
import socket
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

import requests
from requests import Response
from requests.exceptions import RequestException, Timeout

from app.config import settings
from app.services.network_scanner import scan_network, scan_metadata, validate_target


class AgentSecurityError(Exception):
    pass


class AgentClient:
    def __init__(self, platform_url: str, agent_name: str, version: str, session: Optional[requests.Session] = None):
        self.platform_url = platform_url.rstrip("/")
        self.agent_name = agent_name
        self.version = version
        self.hostname = socket.gethostname()
        self.session = session or requests.Session()
        self.session.headers.update({"Content-Type": "application/json"})
        self.agent_id: Optional[str] = None
        self.agent_secret: Optional[str] = None
        self.access_token: Optional[str] = None
        self.token_expires_at: Optional[datetime] = None
        self.session.verify = True
        self.timeout = 10

    def _secure_request(self, method: str, path: str, **kwargs: Any) -> Response:
        url = f"{self.platform_url}{path}"
        if self.access_token:
            self.session.headers.update({"Authorization": f"Bearer {self.access_token}"})
        kwargs.setdefault("timeout", self.timeout)
        try:
            response = self.session.request(method, url, **kwargs)
        except (RequestException, Timeout) as exc:
            raise AgentSecurityError(f"Agent network failure: {exc}") from exc
        if response.status_code >= 400:
            raise AgentSecurityError(f"Agent request failed: {response.status_code} {response.text}")
        return response

    def register(self, description: Optional[str] = None, registration_key: Optional[str] = None) -> Dict[str, Any]:
        payload = {
            "agent_name": self.agent_name,
            "hostname": self.hostname,
            "version": self.version,
            "description": description,
        }
        headers = {}
        if registration_key:
            headers["X-Agent-Registration-Key"] = registration_key
        response = self._secure_request("POST", "/agent/register", json=payload, headers=headers)
        data = response.json()
        if not data.get("agent_id") or not data.get("agent_secret"):
            raise AgentSecurityError("Invalid registration response from server")
        self.agent_id = data["agent_id"]
        self.agent_secret = data["agent_secret"]
        return data

    def authenticate(self) -> Dict[str, Any]:
        if not self.agent_id or not self.agent_secret:
            raise AgentSecurityError("Agent credentials are not configured.")
        payload = {"agent_id": self.agent_id, "agent_secret": self.agent_secret}
        response = self._secure_request("POST", "/agent/authenticate", json=payload)
        data = response.json()
        self.access_token = data["access_token"]
        expires_in = data.get("expires_in", 3600)
        self.token_expires_at = datetime.now(timezone.utc) + timedelta(seconds=expires_in)
        return data

    def heartbeat(self) -> Dict[str, Any]:
        if not self.access_token:
            raise AgentSecurityError("Agent is not authenticated.")
        payload = {"version": self.version, "hostname": self.hostname}
        response = self._secure_request("POST", "/agent/heartbeat", json=payload)
        data = response.json()
        return data

    def retrieve_pending_scan(self) -> Optional[Dict[str, Any]]:
        if not self.access_token:
            raise AgentSecurityError("Agent is not authenticated.")
        response = self._secure_request("GET", "/agent/scan/pending")
        data = response.json()
        return data if data.get("request_id") else None

    def execute_scan(self, scan_request: Dict[str, Any]) -> Dict[str, Any]:
        target = validate_target(scan_request["target"])
        mode = scan_request.get("mode", "demo")
        authorized = bool(scan_request.get("authorized", False))
        result = scan_network(target, mode=mode, authorized=authorized)
        return {
            "request_id": scan_request["request_id"],
            "status": "completed",
            "result": result,
            "scan_metadata": scan_metadata(result),
        }

    def report_scan_status(self, request_id: str, status: str, message: Optional[str] = None) -> Dict[str, Any]:
        if not self.access_token:
            raise AgentSecurityError("Agent is not authenticated.")
        payload = {"request_id": request_id, "status": status, "message": message}
        response = self._secure_request("POST", "/agent/scan/status", json=payload)
        return response.json()

    def upload_scan_result(self, request_id: str, result: list[dict[str, Any]], error_message: Optional[str] = None) -> Dict[str, Any]:
        if not self.access_token:
            raise AgentSecurityError("Agent is not authenticated.")
        payload = {
            "request_id": request_id,
            "status": "completed" if not error_message else "failed",
            "result": result,
            "error_message": error_message,
        }
        response = self._secure_request("POST", "/agent/scan/result", json=payload)
        return response.json()

    def is_token_valid(self) -> bool:
        return self.access_token is not None and self.token_expires_at and datetime.now(timezone.utc) < self.token_expires_at

    def secure_agent_secret(self) -> str:
        if not self.agent_secret:
            raise AgentSecurityError("Agent secret is unavailable.")
        return hmac.new(self.agent_secret.encode(), self.agent_id.encode(), hashlib.sha256).hexdigest()
