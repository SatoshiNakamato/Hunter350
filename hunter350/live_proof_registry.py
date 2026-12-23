"""Registry of production-target proof adapters trusted by the evidence pipeline.

This is intentionally an allowlist, not an auto-discovery mechanism. Adding a class
requires a real adapter, a typed proof contract, independent tests, and a review.
Fixture adapters and signal-only scanners must never be registered here.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class LiveProofAdapter:
    adapter_id: str
    vulnerability_classes: frozenset[str]
    evidence_origin: str


@dataclass(frozen=True)
class LiveChainEdgeAdapter:
    adapter_id: str
    source_class: str
    target_class: str
    evidence_origin: str
    chain_contract: str


LIVE_CHAIN_EDGE_ADAPTERS: dict[str, LiveChainEdgeAdapter] = {
    "owned_callback_ssrf_redirect_chain.v1": LiveChainEdgeAdapter(
        adapter_id="owned_callback_ssrf_redirect_chain.v1",
        source_class="ssrf",
        target_class="open_redirect",
        evidence_origin="RESEARCHER_OWNED_CALLBACK",
        chain_contract="ssrf_open_redirect_chain",
    ),
}


LIVE_PROOF_ADAPTERS: dict[str, LiveProofAdapter] = {
    "owned_synthetic_authorization.v1": LiveProofAdapter(
        adapter_id="owned_synthetic_authorization.v1",
        vulnerability_classes=frozenset({"authorization", "idor", "api_exposure"}),
        evidence_origin="RESEARCHER_OWNED_SYNTHETIC_RESOURCE",
    ),
    "owned_callback_ssrf.v1": LiveProofAdapter(
        adapter_id="owned_callback_ssrf.v1",
        vulnerability_classes=frozenset({"ssrf"}),
        evidence_origin="RESEARCHER_OWNED_CALLBACK",
    ),
    "owned_callback_ssrf_redirect_chain.v1": LiveProofAdapter(
        adapter_id="owned_callback_ssrf_redirect_chain.v1",
        vulnerability_classes=frozenset({"ssrf", "open_redirect", "ssrf_open_redirect_chain"}),
        evidence_origin="RESEARCHER_OWNED_CALLBACK",
    ),
    "isolated_browser_dom_canary.v1": LiveProofAdapter(
        adapter_id="isolated_browser_dom_canary.v1",
        vulnerability_classes=frozenset({"xss"}),
        evidence_origin="ISOLATED_BROWSER_CANARY",
    ),
}


def trusted_live_adapter(adapter_id: str, vulnerability_class: str) -> bool:
    """Return true only for an explicitly registered adapter/class pairing."""
    adapter = LIVE_PROOF_ADAPTERS.get(str(adapter_id or "").strip())
    kind = str(vulnerability_class or "").strip().lower()
    return bool(adapter and kind and kind in adapter.vulnerability_classes)


def live_chain_edge_adapter_catalog() -> dict:
    return {
        adapter_id: {
            "source_class": adapter.source_class,
            "target_class": adapter.target_class,
            "evidence_origin": adapter.evidence_origin,
            "chain_contract": adapter.chain_contract,
            "registration_status": "TRUSTED_CHAIN_EDGE_ADAPTER",
        }
        for adapter_id, adapter in sorted(LIVE_CHAIN_EDGE_ADAPTERS.items())
    }


def live_adapter_catalog() -> dict:
    """Safe capability inventory; registration is not runtime readiness or proof."""
    return {
        adapter_id: {
            "vulnerability_classes": sorted(adapter.vulnerability_classes),
            "evidence_origin": adapter.evidence_origin,
            "registration_status": "TRUSTED_ADAPTER_IMPLEMENTATION",
        }
        for adapter_id, adapter in sorted(LIVE_PROOF_ADAPTERS.items())
    }
