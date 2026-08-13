"""Seed one explicitly-labelled demo scan when the store is empty."""

from datetime import datetime, timezone

from app.auth import get_password_hash
from app.database.mongodb import assets_collection, scan_collection, users_collection, storage_mode
from app.services.ai_risk_engine import calculate_ai_risk
from app.services.asset_classifier import classify_asset
from app.services.network_scanner import scan_metadata, scan_network
from app.services.priority_engine import calculate_priority
from app.services.threat_intelligence import enrich_with_threat_intelligence
from app.services.vulnerability_engine import detect_vulnerabilities


def seed_database():
    if scan_collection.count_documents({}) == 0:
        raw_scan = scan_network("demo.lab.local", mode="demo")
        assets = classify_asset(raw_scan)
        vulnerabilities = enrich_with_threat_intelligence(detect_vulnerabilities(assets))
        risk = calculate_ai_risk(vulnerabilities, assets)
        scan_collection.insert_one(
            {
                "target": "demo.lab.local",
                "timestamp": datetime.now(timezone.utc),
                "assets": assets,
                "vulnerabilities": vulnerabilities,
                "prioritized_vulnerabilities": calculate_priority(vulnerabilities, assets),
                "risk": risk,
                "scan_metadata": scan_metadata(raw_scan),
            }
        )
        for asset in assets:
            assets_collection.update_one(
                {"ip": asset["ip"]},
                {"$set": {**asset, "last_scanned": datetime.now(timezone.utc)}},
                upsert=True,
            )

    if users_collection.count_documents({"email": "demo@security.ai"}) == 0:
        users_collection.insert_one(
            {
                "email": "demo@security.ai",
                "full_name": "Demo User",
                "hashed_password": get_password_hash("Demo1234!"),
                "roles": ["user"],
                "is_active": True,
                "organization_id": "default_org",
                "created_at": datetime.now(timezone.utc),
                "updated_at": datetime.now(timezone.utc),
            }
        )
