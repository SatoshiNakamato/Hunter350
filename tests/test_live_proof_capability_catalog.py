"""Production proof readiness must never be inferred from fixture readiness."""
from unittest.mock import patch

from hunter350.class_validators import _adapter_runtime_status, coverage_catalog


def test_browser_proof_readiness_requires_a_usable_executable():
    with (
        patch.dict("os.environ", {"HUNTER350_BROWSER_ENABLED": "true"}),
        patch("hunter350.browser.browser_runtime_preflight",
              return_value={"status": "BROWSER_EXECUTABLE_UNAVAILABLE"}),
        patch("hunter350.browser._browser_memory_admission") as admission,
    ):
        ready, status = _adapter_runtime_status(
            "isolated_browser_dom_canary", "bounded_live_proof",
            "sample-program", "xss",
        )
    assert ready is False
    assert status == "BROWSER_EXECUTABLE_UNAVAILABLE"
    admission.assert_not_called()


def test_browser_proof_readiness_requires_current_memory_admission():
    with (
        patch.dict("os.environ", {"HUNTER350_BROWSER_ENABLED": "true"}),
        patch("hunter350.browser.browser_runtime_preflight",
              return_value={"status": "READY"}),
        patch("hunter350.browser._browser_memory_admission",
              return_value={"admitted": False, "reason": "RAW_HEADROOM_LOW"}),
    ):
        ready, status = _adapter_runtime_status(
            "isolated_browser_dom_canary", "bounded_live_proof",
            "sample-program", "xss",
        )
    assert ready is False
    assert status == "BROWSER_RAW_HEADROOM_LOW"


def test_browser_proof_readiness_passes_only_after_preflight_and_admission():
    with (
        patch.dict("os.environ", {"HUNTER350_BROWSER_ENABLED": "true"}),
        patch("hunter350.browser.browser_runtime_preflight",
              return_value={"status": "READY"}),
        patch("hunter350.browser._browser_memory_admission",
              return_value={"admitted": True}),
    ):
        ready, status = _adapter_runtime_status(
            "isolated_browser_dom_canary", "bounded_live_proof",
            "sample-program", "xss",
        )
    assert ready is True
    assert status == "LIVE_PROOF_ADAPTER_READY"


def test_fixture_ready_classes_are_not_reportable_live_proof_capabilities():
    with (
        patch("hunter350.class_validators._adapter_runtime_status",
              return_value=(True, "TEST_RUNTIME_READY")),
        patch("hunter350.approved_fixture_validators.fixture_readiness",
              return_value={
                  "ready_classes": ["sql_injection", "command_injection", "xxe"],
                  "blocked_classes": {},
              }),
    ):
        catalog = coverage_catalog("sample-program")

    assert catalog["sql_injection"]["runtime_ready"] is True
    assert catalog["sql_injection"]["report_proof_capable"] is False
    assert catalog["sql_injection"]["report_proof_ready"] is False
    assert catalog["sql_injection"]["capability_gap"] == "FIXTURE_ONLY_NOT_REPORT_PROOF"

    assert catalog["command_injection"]["runtime_ready"] is True
    assert catalog["command_injection"]["report_proof_ready"] is False


def test_only_registered_adapter_class_pairs_can_be_report_proof_ready():
    with (
        patch("hunter350.class_validators._adapter_runtime_status",
              return_value=(True, "TEST_RUNTIME_READY")),
        patch("hunter350.approved_fixture_validators.fixture_readiness",
              return_value={"ready_classes": [], "blocked_classes": {}}),
    ):
        catalog = coverage_catalog("sample-program")

    ready = {
        name for name, row in catalog.items()
        if row["report_proof_ready"]
    }
    assert ready == {
        "authorization", "idor", "api_exposure", "ssrf", "xss",
        "ssrf_open_redirect_chain",
    }
    assert catalog["open_redirect"]["capability_gap"] == "SIGNAL_ONLY_NOT_REPORT_PROOF"
    assert catalog["graphql"]["capability_gap"] == "SIGNAL_ONLY_NOT_REPORT_PROOF"
