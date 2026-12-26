"""Regression tests for the captured Wickr policy's deny-only scope overlay."""
import json
from pathlib import Path

from hunter350.scope import scope_asset_from_api, url_is_in_scope

ROOT = Path(__file__).resolve().parents[1]


def _asset(identifier: str, *, eligible: bool = True, kind: str = "DOMAIN"):
    return scope_asset_from_api(
        {"id": "wickr-test-scope", "attributes": {
            "asset_type": kind, "asset_identifier": identifier,
            "eligible_for_submission": eligible, "eligible_for_bounty": eligible,
            "reference": "wickr-test-scope",
        }}, "wickr",
    )


def test_baseline_preserves_all_fourteen_scope_rows_and_excludes_leaderboard():
    baseline = json.loads((ROOT / "config" / "wickr_hackerone_policy_baseline.json").read_text())
    assert len(baseline["scope_assets"]) == 14
    identifiers = {row["identifier"] for row in baseline["scope_assets"]}
    assert {"www.wickr.com", "support.wickr.com", "admin.wickr.com"} <= identifiers
    assert all("leaderboard" not in key.lower() for key in baseline)


def test_ineligible_domains_are_denied_even_if_live_api_marks_them_eligible():
    for host in ("www.wickr.com", "support.wickr.com"):
        asset = _asset(host, eligible=True)
        assert asset is not None
        assert not url_is_in_scope(f"https://{host}/", asset)


def test_admin_requires_live_eligible_scope_row_and_is_not_baseline_granted():
    asset = _asset("admin.wickr.com", eligible=True)
    assert asset is not None
    assert url_is_in_scope("https://admin.wickr.com/", asset)
    ineligible = _asset("admin.wickr.com", eligible=False)
    assert ineligible is not None
    assert not url_is_in_scope("https://admin.wickr.com/", ineligible)


def test_software_scope_labels_do_not_become_guessed_hostnames():
    baseline = json.loads((ROOT / "config" / "wickr_hackerone_policy_baseline.json").read_text())
    software = [row for row in baseline["scope_assets"] if row["type"] == "OTHER"]
    assert len(software) == 11
    assert all("mapping_rule" in row for row in software)
    assert all("*." not in row["identifier"] for row in software)


def test_wickr_deny_overlay_does_not_change_other_programs():
    asset = scope_asset_from_api(
        {"id": "other-scope", "attributes": {
            "asset_type": "DOMAIN", "asset_identifier": "www.wickr.com",
            "eligible_for_submission": True, "eligible_for_bounty": True,
            "reference": "other-scope",
        }}, "another-program",
    )
    assert asset is not None
    assert url_is_in_scope("https://www.wickr.com/", asset)
