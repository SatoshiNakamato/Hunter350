"""Tests for unauthenticated public HackerOne program discovery."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350 import hackerone


def public_team(handle, state="public_mode", submission="open"):
    return {
        "id": "team-" + handle,
        "handle": handle,
        "name": handle.title(),
        "state": state,
        "submission_state": submission,
        "offers_bounties": True,
        "currency": "USD",
        "policy": "Automated security testing is permitted within defined scope.",
        "minimum_bounty_table_value": 100,
        "scope_description": "Only listed assets are in scope.",
    }


class HackerOnePublicDiscoveryTests(unittest.TestCase):
    def test_repository_config_activates_only_wickr(self):
        config = (
            Path(__file__).resolve().parent.parent
            / "config" / "hackerone_program_urls.txt"
        )
        self.assertEqual(
            hackerone.configured_program_handles(config),
            ["wickr"],
        )
        content = config.read_text(encoding="utf-8")
        self.assertIn("https://hackerone.com/wickr?type=team", content)
        self.assertNotIn("https://hackerone.com/stripchat", content)
        self.assertNotIn("https://hackerone.com/shopify", content)

    def test_normalized_program_url_preserves_team_page_selector(self):
        program = hackerone._program(public_team("wickr"))
        self.assertEqual(
            program["url"],
            "https://hackerone.com/wickr?type=team",
        )

    def test_configured_urls_are_deduplicated_and_sorted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "programs.txt"
            path.write_text(
                "https://hackerone.com/shopify?type=team\n"
                "https://hackerone.com/wickr?type=team\n"
                "https://hackerone.com/shopify\n",
                encoding="utf-8",
            )
            self.assertEqual(
                hackerone.configured_program_handles(path),
                ["shopify", "wickr"],
            )

    def test_discovery_uses_public_graphql_for_each_configured_seed(self):
        with (
            patch.object(
                hackerone, "configured_program_handles",
                return_value=["wickr", "stripchat", "shopify"],
            ),
            patch.object(
                hackerone, "_graphql",
                side_effect=lambda query, variables: {
                    "team": public_team(variables["handle"])
                },
            ) as graphql,
            patch.dict("os.environ", {
                "HACKERONE_USERNAME": "",
                "HACKERONE_API_USERNAME": "",
                "HACKERONE_API_TOKEN": "",
            }, clear=False),
        ):
            rows = hackerone.discover_programs()
        self.assertEqual(
            [row["handle"] for row in rows],
            ["shopify", "stripchat", "wickr"],
        )
        self.assertEqual(graphql.call_count, 3)
        self.assertTrue(all(
            row["discovery_source"] == "public_hackerone_graphql"
            for row in rows
        ))

    def test_one_unavailable_seed_does_not_block_other_programs(self):
        with (
            patch.object(
                hackerone,
                "configured_program_handles",
                return_value=["wickr", "shopify", "stripchat"],
            ),
            patch.object(
                hackerone,
                "fetch_program_details",
                side_effect=[
                    hackerone.HackerOneError("temporary public lookup failure"),
                    public_team("shopify"),
                    public_team("stripchat"),
                ],
            ),
        ):
            rows = hackerone.discover_programs()
        self.assertEqual(
            [row["handle"] for row in rows],
            ["shopify", "stripchat"],
        )

    def test_all_unavailable_seeds_raise_error_with_bounded_root_cause(self):
        with (
            patch.object(
                hackerone,
                "configured_program_handles",
                return_value=["wickr"],
            ),
            patch.object(
                hackerone,
                "fetch_program_details",
                side_effect=hackerone.HackerOneError(
                    "temporary failure", diagnostic_code="http_503"
                ),
            ),
        ):
            with self.assertRaisesRegex(
                hackerone.HackerOneError,
                r"Unable to retrieve any configured public HackerOne programs.*wickr:http_503",
            ):
                hackerone.discover_programs()

    def test_partial_seed_failure_is_logged_without_blocking_successful_seeds(self):
        from contextlib import redirect_stdout
        from io import StringIO

        output = StringIO()
        with (
            patch.object(
                hackerone,
                "configured_program_handles",
                return_value=["wickr", "shopify"],
            ),
            patch.object(
                hackerone,
                "fetch_program_details",
                side_effect=[
                    hackerone.HackerOneError("HTTP 503; temporary failure", diagnostic_code="http_503"),
                    public_team("shopify"),
                ],
            ),
            redirect_stdout(output),
        ):
            rows = hackerone.discover_programs()

        self.assertEqual([row["handle"] for row in rows], ["shopify"])
        self.assertIn("seed=@wickr", output.getvalue())
        self.assertIn("reason=http_503", output.getvalue())

    def test_private_or_closed_program_is_not_research_eligible(self):
        private = hackerone._program(
            public_team("private", state="private_mode")
        )
        closed = hackerone._program(
            public_team("closed", submission="closed")
        )
        self.assertFalse(private["research_eligible"])
        self.assertFalse(closed["research_eligible"])

    def test_missing_public_program_fails_closed(self):
        with patch.object(hackerone, "_graphql", return_value={"team": None}):
            with self.assertRaisesRegex(
                hackerone.HackerOneError, "not publicly readable"
            ):
                hackerone.fetch_program_details("not-public")

    def test_missing_policy_fails_closed(self):
        team = public_team("wickr")
        team["policy"] = ""
        with patch.object(hackerone, "_graphql", return_value={"team": team}):
            with self.assertRaisesRegex(
                hackerone.HackerOneError, "no readable current policy"
            ):
                hackerone.fetch_program_details("wickr")

    def test_invalid_seed_url_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "programs.txt"
            path.write_text(
                "https://hackerone.com.evil.example/wickr\n",
                encoding="utf-8",
            )
            with self.assertRaises(hackerone.HackerOneError):
                hackerone.configured_program_handles(path)


if __name__ == "__main__":
    unittest.main()
