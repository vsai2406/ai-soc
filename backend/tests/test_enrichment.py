import pytest

from app.enrichment import EnrichmentService


def test_asset_inventory_is_case_insensitive_and_offline_ip_is_not_malicious() -> None:
    service = EnrichmentService()

    asset = service.asset_for_host("WIN-SRV-01.LAB")
    reputation = service.reputation_for_ip("198.51.100.24")

    assert asset is not None
    assert asset.criticality == "critical"
    assert asset.environment == "lab"
    assert reputation.classification == "documentation"
    assert reputation.score == 0
    assert reputation.source == "offline-demo-dataset"


def test_unknown_ip_uses_explicit_offline_fallback_and_cache() -> None:
    service = EnrichmentService()

    first = service.reputation_for_ip("10.10.10.10")
    second = service.reputation_for_ip("10.10.10.10")

    assert first is second
    assert first.classification == "private"
    assert first.source == "offline-fallback"
    assert first.score == 0


def test_invalid_ip_is_not_silently_classified() -> None:
    with pytest.raises(ValueError):
        EnrichmentService().reputation_for_ip("not-an-ip")
