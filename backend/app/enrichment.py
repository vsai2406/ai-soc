import csv
import ipaddress
import json
import os
import threading
import time
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

_workspace_root = Path(__file__).resolve().parents[2]
_container_root = Path("/app")
PROJECT_ROOT = _container_root if (_container_root / "samples").exists() else _workspace_root
DOCUMENTATION_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


class AssetContext(BaseModel):
    asset_id: str
    host: str
    criticality: Literal["low", "medium", "high", "critical"]
    owner: str
    environment: str


class IPReputation(BaseModel):
    ip: str
    classification: Literal[
        "documentation",
        "private",
        "global",
        "reserved",
        "unknown",
        "suspicious",
        "malicious",
    ]
    score: int = Field(ge=0, le=100)
    reason: str
    source: str
    address_scope: Literal["documentation", "private", "global", "reserved"]


class IncidentEnrichment(BaseModel):
    assets: list[AssetContext]
    indicators: list[IPReputation]


@dataclass(frozen=True)
class CachedReputation:
    value: IPReputation
    expires_at: float


@lru_cache(maxsize=1)
def _asset_inventory() -> dict[str, AssetContext]:
    path = Path(
        os.getenv(
            "ASSET_INVENTORY_PATH",
            str(PROJECT_ROOT / "samples" / "asset-inventory.csv"),
        )
    )
    assets: dict[str, AssetContext] = {}
    with path.open(newline="", encoding="utf-8") as inventory_file:
        for row in csv.DictReader(inventory_file):
            asset = AssetContext.model_validate(row)
            host_key = asset.host.casefold()
            if host_key in assets:
                raise ValueError(f"Duplicate host in asset inventory: {asset.host}")
            assets[host_key] = asset
    return assets


@lru_cache(maxsize=1)
def _offline_reputation() -> dict[str, dict[str, str | int]]:
    path = Path(
        os.getenv(
            "OFFLINE_REPUTATION_PATH",
            str(PROJECT_ROOT / "samples" / "offline-ip-reputation.json"),
        )
    )
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Offline IP reputation data must be a JSON object")
    normalized: dict[str, dict[str, str | int]] = {}
    for raw_ip, item in data.items():
        ip = str(ipaddress.ip_address(raw_ip))
        if not isinstance(item, dict):
            raise ValueError(f"Invalid offline reputation record for {ip}")
        classification = item.get("classification")
        score = item.get("score")
        reason = item.get("reason")
        if (
            classification not in {"documentation", "suspicious", "malicious"}
            or not isinstance(score, int)
            or not 0 <= score <= 100
            or not isinstance(reason, str)
        ):
            raise ValueError(f"Invalid offline reputation record for {ip}")
        normalized[ip] = {
            "classification": classification,
            "score": score,
            "reason": reason,
        }
    return normalized


def _address_scope(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if any(address in network for network in DOCUMENTATION_NETWORKS):
        return "documentation"
    if address.is_private:
        return "private"
    if address.is_global:
        return "global"
    return "reserved"


class EnrichmentService:
    def __init__(self, ttl_seconds: int = 300, max_cache_entries: int = 1024):
        self._ttl_seconds = ttl_seconds
        self._max_cache_entries = max_cache_entries
        self._cache: dict[str, CachedReputation] = {}
        self._lock = threading.Lock()

    def asset_for_host(self, host: str | None) -> AssetContext | None:
        if not host:
            return None
        return _asset_inventory().get(host.casefold())

    def asset_inventory(self) -> list[AssetContext]:
        return sorted(
            _asset_inventory().values(),
            key=lambda asset: asset.host.casefold(),
        )

    def reputation_for_ip(self, value: str) -> IPReputation:
        address = ipaddress.ip_address(value)
        normalized_ip = str(address)
        now = time.monotonic()
        with self._lock:
            cached = self._cache.get(normalized_ip)
            if cached and cached.expires_at > now:
                return cached.value
            if cached:
                del self._cache[normalized_ip]

            offline = _offline_reputation().get(normalized_ip)
            scope = _address_scope(address)
            if offline:
                record = IPReputation(
                    ip=normalized_ip,
                    classification=offline["classification"],
                    score=offline["score"],
                    reason=offline["reason"],
                    source="offline-demo-dataset",
                    address_scope=scope,
                )
            else:
                record = IPReputation(
                    ip=normalized_ip,
                    classification=scope,
                    score=0,
                    reason="No matching entry in the offline demo dataset.",
                    source="offline-fallback",
                    address_scope=scope,
                )
            if len(self._cache) >= self._max_cache_entries:
                oldest = min(
                    self._cache,
                    key=lambda key: self._cache[key].expires_at,
                )
                del self._cache[oldest]
            self._cache[normalized_ip] = CachedReputation(
                value=record,
                expires_at=now + self._ttl_seconds,
            )
            return record

    def enrich_incident(
        self,
        hosts: set[str],
        ips: set[str],
    ) -> IncidentEnrichment:
        assets = [
            asset
            for host in sorted(hosts, key=str.casefold)
            if (asset := self.asset_for_host(host)) is not None
        ]
        indicators = [
            self.reputation_for_ip(ip)
            for ip in sorted(ips, key=str.casefold)
        ]
        return IncidentEnrichment(assets=assets, indicators=indicators)


enrichment_service = EnrichmentService()
