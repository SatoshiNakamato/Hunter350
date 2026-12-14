"""Tests for offline asset-specific workflows and authorization boundaries."""
import tempfile
import unittest
import zipfile
from pathlib import Path

from hunter350.asset_workflows import (
    inspect_mobile_archive, inspect_source_tree, network_asset_allows,
    parse_authorized_asset, AssetWorkflowError,
)


def scope(kind, identifier, ref="r1"):
    return {"id": ref, "attributes": {"asset_type": kind,
        "asset_identifier": identifier, "reference": ref,
        "eligible_for_bounty": True, "eligible_for_submission": True}}


class AssetWorkflowTests(unittest.TestCase):
    def test_ip_and_cidr_assets_parse_but_do_not_grant_unspecified_ports(self):
        ip = parse_authorized_asset(scope("IP_ADDRESS", "192.0.2.10"), "p")
        cidr = parse_authorized_asset(scope("CIDR", "192.0.2.0/24"), "p")
        self.assertIsNotNone(ip)
        self.assertIsNotNone(cidr)
        self.assertFalse(network_asset_allows(ip, "192.0.2.10", 443, "https"))
        self.assertFalse(network_asset_allows(cidr, "192.0.2.12", 443, "https"))
        explicit = scope("CIDR", "192.0.2.0/24")
        explicit["attributes"]["authorized_ports"] = [443, 8443]
        # Untrusted scope-row fields cannot grant network ports.
        untrusted = parse_authorized_asset(explicit, "p")
        self.assertFalse(network_asset_allows(untrusted, "192.0.2.12", 8443))
        granted = parse_authorized_asset(explicit, "p", explicit_port_grant=[443, 8443], port_grant_reference="signed-grant-1")
        self.assertTrue(network_asset_allows(granted, "192.0.2.12", 8443))
        self.assertEqual(granted.port_grant_reference, "signed-grant-1")
        self.assertFalse(network_asset_allows(granted, "192.0.2.12", 22))
        from dataclasses import replace
        self.assertFalse(network_asset_allows(replace(granted, port_grant_reference=""), "192.0.2.12", 8443))
        self.assertFalse(network_asset_allows(granted, "192.0.3.12", 8443))
        self.assertIsNone(parse_authorized_asset(explicit, "p", explicit_port_grant=[8443]))
        self.assertIsNone(parse_authorized_asset(explicit, "p", explicit_port_grant=[0], port_grant_reference="grant"))
        self.assertFalse(network_asset_allows(granted, "192.0.2.12", "not-a-port"))
        self.assertIsNone(parse_authorized_asset(scope("CIDR", "192.0.2.1/24"), "p"))

    def test_url_scope_binds_explicit_nondefault_port(self):
        asset = parse_authorized_asset(scope("URL", "https://example.com:8443/app"), "p")
        self.assertTrue(network_asset_allows(asset, "example.com", 8443, "https"))
        self.assertFalse(network_asset_allows(asset, "example.com", 443, "https"))
        self.assertFalse(network_asset_allows(asset, "example.com", 8443, "http"))
        self.assertTrue(network_asset_allows(asset, "example.com", 8443, "https", "/app/profile"))
        self.assertFalse(network_asset_allows(asset, "example.com", 8443, "https", "/application"))
        self.assertFalse(network_asset_allows(asset, "example.com", 8443, "https", "/app/../admin"))
        self.assertFalse(network_asset_allows(asset, "example.com", 8443, "https", "/app/%252e%252e/admin"))
        self.assertIsNone(parse_authorized_asset(scope("URL", "https://example.com/app/%252e%252e/admin"), "p"))

    def test_domain_scope_does_not_authorize_nondefault_ports(self):
        asset = parse_authorized_asset(scope("DOMAIN", "example.com"), "p")
        self.assertTrue(network_asset_allows(asset, "example.com", 443, "https"))
        self.assertFalse(network_asset_allows(asset, "example.com", 8443, "https"))

    def test_mobile_archive_inventory_and_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "sample.apk"
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr("AndroidManifest.xml", b"binary")
                z.writestr("classes.dex", b"dex")
                z.writestr("classes10.dex", b"dex10")
            result = inspect_mobile_archive(apk, "android")
            self.assertTrue(result["metadata"]["manifest_present"])
            self.assertIn("classes10.dex", result["metadata"]["dex_files"])
            self.assertEqual(len(result["sha256"]), 64)
            self.assertFalse(result["execution_performed"])

    def test_mobile_archive_rejects_duplicate_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "duplicate.apk"
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr("classes.dex", b"one")
                z.writestr("classes.dex", b"two")
            with self.assertRaises(AssetWorkflowError):
                inspect_mobile_archive(apk, "android")

    def test_mobile_archive_rejects_dot_segment_and_windows_paths(self):
        for member in ("folder/./file", "C:/Windows/file", "folder//file"):
            with self.subTest(member=member), tempfile.TemporaryDirectory() as tmp:
                apk = Path(tmp) / "bad.apk"
                with zipfile.ZipFile(apk, "w") as z:
                    z.writestr(member, b"x")
                with self.assertRaises(AssetWorkflowError):
                    inspect_mobile_archive(apk, "android")

    def test_mobile_archive_rejects_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "bad.apk"
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr("../escape", b"x")
            with self.assertRaises(AssetWorkflowError):
                inspect_mobile_archive(apk, "android")

    def test_ios_info_plist_metadata(self):
        import plistlib
        with tempfile.TemporaryDirectory() as tmp:
            ipa = Path(tmp) / "sample.ipa"
            data = plistlib.dumps({"CFBundleIdentifier": "com.example.app",
                                   "CFBundleName": "Example", "CFBundleVersion": "1"})
            with zipfile.ZipFile(ipa, "w") as z:
                z.writestr("Payload/Example.app/Info.plist", data)
            result = inspect_mobile_archive(ipa, "ios")
            self.assertEqual(result["metadata"]["app_info_plists"][0]["bundle_identifier"],
                             "com.example.app")

    def test_android_text_manifest_extracts_exported_components_and_security_flags(self):
        manifest = b'''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
          <uses-permission android:name="android.permission.INTERNET" />
          <application android:debuggable="true" android:usesCleartextTraffic="true">
            <activity android:name=".PublicActivity" android:exported="true">
              <intent-filter><action android:name="android.intent.action.VIEW" /><category android:name="android.intent.category.BROWSABLE" /><data android:scheme="example" android:host="open" /></intent-filter>
            </activity>
          </application>
        </manifest>'''
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "manifest.apk"
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr("AndroidManifest.xml", manifest)
            result = inspect_mobile_archive(apk, "android")
        metadata = result["metadata"]
        self.assertEqual(metadata["manifest_format"], "TEXT_XML_PARSED")
        self.assertIn("android.permission.INTERNET", metadata["permissions"])
        self.assertTrue(any(x["rule_id"] == "ANDROID_EXPORTED_COMPONENT_NO_PERMISSION"
                            for x in metadata["manifest_analysis_leads"]))
        self.assertTrue(any(x["rule_id"] == "ANDROID_DEBUGGABLE"
                            for x in metadata["manifest_analysis_leads"]))
        self.assertEqual(metadata["exported_components"][0]["intent_filters"][0]["data"][0]["{http://schemas.android.com/apk/res/android}scheme"], "example")

    def test_ios_info_plist_reports_ats_and_url_scheme_leads(self):
        import plistlib
        data = plistlib.dumps({
            "CFBundleIdentifier": "com.example.app",
            "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
            "CFBundleURLTypes": [{"CFBundleURLSchemes": ["exampleapp"]}],
        })
        with tempfile.TemporaryDirectory() as tmp:
            ipa = Path(tmp) / "sample.ipa"
            with zipfile.ZipFile(ipa, "w") as z:
                z.writestr("Payload/Example.app/Info.plist", data)
            result = inspect_mobile_archive(ipa, "ios")
        plist = result["metadata"]["app_info_plists"][0]
        self.assertIn("exampleapp", plist["url_schemes"])
        self.assertTrue(plist["ats"]["allows_arbitrary_loads"])
        self.assertEqual(plist["static_analysis_leads"][0]["rule_id"], "IOS_ATS_ARBITRARY_LOADS")

    def test_source_tree_rejects_symlink_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = root / "real"
            real.mkdir()
            link = root / "link"
            link.symlink_to(real, target_is_directory=True)
            with self.assertRaises(AssetWorkflowError):
                inspect_source_tree(link)

    def test_source_tree_marks_symlink_files_as_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target.py"
            target.write_text("print(1)", encoding="utf-8")
            link = root / "link.py"
            link.symlink_to(target)
            result = inspect_source_tree(root)
            self.assertFalse(result["inventory_complete"])
            self.assertTrue(any(item["path"] == "link.py" for item in result["skipped_files"]))

    def test_source_tree_enforces_total_read_size_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.py").write_bytes(b"a" * 20)
            (root / "b.py").write_bytes(b"b" * 20)
            with self.assertRaises(AssetWorkflowError):
                inspect_source_tree(root, max_total_bytes=30)

    def test_source_tree_reports_bytes_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.py").write_bytes(b"abc")
            result = inspect_source_tree(root)
            self.assertEqual(result["bytes_read"], 3)

    def test_source_tree_runs_multilanguage_static_analysis_as_unvalidated_leads(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "unsafe.py").write_text(
                "import subprocess\nsubprocess.run(user_input, shell=True)\neval(user_input)\n",
                encoding="utf-8",
            )
            (root / "unsafe.js").write_text(
                "const { exec } = require('child_process');\nexec(userInput);\nelement.innerHTML = value;\n",
                encoding="utf-8",
            )
            result = inspect_source_tree(root)
        rules = {item["rule_id"] for item in result["static_analysis_leads"]}
        self.assertIn("PY_SUBPROCESS_SHELL_TRUE", rules)
        self.assertIn("PY_DYNAMIC_CODE_EXECUTION", rules)
        self.assertIn("JS_CHILD_PROCESS_EXEC", rules)
        self.assertIn("JS_DANGEROUS_HTML_SINK", rules)
        self.assertEqual({item["status"] for item in result["static_analysis_leads"]},
                         {"UNVALIDATED_STATIC_ANALYSIS_LEAD"})
        self.assertIn("python", result["languages_analyzed"])
        self.assertIn("javascript", result["languages_analyzed"])

    def test_source_tree_inventory_redacts_secret_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text('{"name":"sample"}', encoding="utf-8")
            (root / "config.py").write_text('API_KEY = "abcdefghijklmnop1234"\n', encoding="utf-8")
            result = inspect_source_tree(root)
            self.assertIn("package.json", result["dependency_manifests"])
            self.assertEqual(result["secret_pattern_leads"][0]["value"], "[REDACTED]")
            self.assertNotIn("abcdefghijklmnop1234", str(result))


if __name__ == "__main__":
    unittest.main()
