"""Production proof readiness must never be inferred from fixture readiness."""
from unittest.mock import patch

from hunter350.class_validators import coverage_catalog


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
    assert ready == {"authorization", "idor", "api_exposure", "ssrf", "xss"}
    assert catalog["open_redirect"]["capability_gap"] == "SIGNAL_ONLY_NOT_REPORT_PROOF"
    assert catalog["graphql"]["capability_gap"] == "SIGNAL_ONLY_NOT_REPORT_PROOF"
