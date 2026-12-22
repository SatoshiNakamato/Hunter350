"""Regression tests for bounded AI provider error summaries."""
from __future__ import annotations

import unittest

from hunter350.autonomous import _bounded_provider_errors


class BoundedProviderErrorsTests(unittest.TestCase):
    def test_provider_mapping_is_preserved_without_dict_slicing(self):
        errors = {"freepi": ["timeout", "invalid response"], "legacy": ["retired"]}
        self.assertEqual(_bounded_provider_errors(errors), errors)

    def test_each_provider_error_list_is_bounded(self):
        errors = {"freepi": [str(index) for index in range(15)]}
        self.assertEqual(
            _bounded_provider_errors(errors),
            {"freepi": [str(index) for index in range(10)]},
        )

    def test_list_shape_remains_supported_and_bounded(self):
        errors = [str(index) for index in range(15)]
        self.assertEqual(_bounded_provider_errors(errors), errors[:10])

    def test_missing_or_unexpected_shape_is_safe(self):
        self.assertEqual(_bounded_provider_errors(None), [])
        self.assertEqual(_bounded_provider_errors("provider failed"), ["provider failed"])


if __name__ == "__main__":
    unittest.main()
