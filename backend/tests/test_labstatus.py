"""Unit tests for the pure update parsers in labstatus."""

import unittest

import labstatus


class ParseHostUpdatesTests(unittest.TestCase):
    def test_ok_zero_count_preserves_status(self):
        details = {
            "updates": {
                "count": 0,
                "status": "OK",
                "security_count": 0,
                "kernel_count": 0,
                "pve_count": 0,
            },
            "timestamp": 1764700000,
        }
        result = labstatus.parse_host_updates(details)
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "OK")
        self.assertEqual(result["count"], 0)
        self.assertEqual(result["checked_at"], 1764700000)

    def test_unknown_with_zero_count_stays_unknown(self):
        details = {
            "updates": {"count": 0, "status": "UNKNOWN"},
            "timestamp": "2026-12-02T14:30:00Z",
        }
        result = labstatus.parse_host_updates(details)
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["count"], 0)

    def test_populates_all_counts(self):
        result = labstatus.parse_host_updates({
            "updates": {
                "count": 7,
                "status": "WARNING",
                "security_count": 2,
                "kernel_count": 1,
                "pve_count": 4,
            },
            "timestamp": 1764700000,
        })
        self.assertEqual(result["count"], 7)
        self.assertEqual(result["security_count"], 2)
        self.assertEqual(result["kernel_count"], 1)
        self.assertEqual(result["pve_count"], 4)

    def test_missing_details_not_ok(self):
        for payload in (None, {}, {"updates": []}, {"updates": "nope"}):
            result = labstatus.parse_host_updates(payload)
            self.assertFalse(result["ok"])
            self.assertIsNone(result["status"])
            self.assertIsNone(result["count"])

    def test_expected_keys(self):
        result = labstatus.parse_host_updates(None)
        self.assertEqual(
            set(result),
            {
                "ok",
                "checked_at",
                "status",
                "count",
                "security_count",
                "kernel_count",
                "pve_count",
            },
        )


class ParseProxmenuxTests(unittest.TestCase):
    def test_stable_false_reports_no_update_and_no_current(self):
        result = labstatus.parse_proxmenux({
            "stable": False,
            "stable_version": "1.2.9",
            "beta": False,
            "beta_version": None,
        })
        self.assertTrue(result["ok"])
        self.assertFalse(result["reported"])
        self.assertIsNone(result["latest"])
        self.assertNotIn("current", result)

    def test_stable_true_uses_stable_version(self):
        result = labstatus.parse_proxmenux({
            "stable": True,
            "stable_version": "1.2.9",
            "beta": False,
            "beta_version": "1.3.0",
        })
        self.assertTrue(result["reported"])
        self.assertEqual(result["latest"], "1.2.9")
        self.assertNotIn("current", result)

    def test_beta_only_uses_beta_version(self):
        result = labstatus.parse_proxmenux({
            "stable": False,
            "stable_version": "1.2.9",
            "beta": True,
            "beta_version": "1.3.0",
        })
        self.assertTrue(result["reported"])
        self.assertEqual(result["latest"], "1.3.0")

    def test_wrapped_update_available_shape(self):
        result = labstatus.parse_proxmenux({
            "update_available": {
                "stable": True,
                "stable_version": "1.2.9",
                "beta": False,
                "beta_version": None,
            }
        })
        self.assertTrue(result["ok"])
        self.assertTrue(result["reported"])
        self.assertEqual(result["latest"], "1.2.9")

    def test_fetched_at_passthrough(self):
        result = labstatus.parse_proxmenux({}, fetched_at=1764700000)
        self.assertEqual(result["fetched_at"], 1764700000)

    def test_missing_payload_not_ok(self):
        result = labstatus.parse_proxmenux(None)
        self.assertFalse(result["ok"])
        self.assertFalse(result["reported"])
        self.assertIsNone(result["latest"])

    def test_expected_keys(self):
        result = labstatus.parse_proxmenux(None)
        self.assertEqual(set(result), {"ok", "fetched_at", "reported", "latest"})


class ParseImmichTests(unittest.TestCase):
    version = {"major": 3, "minor": 4, "patch": 2}

    def test_equal_versions_not_available(self):
        result = labstatus.parse_immich(
            self.version, {"tag_name": "v3.4.2"}, fetched_at=1764700000
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["current"], "3.4.2")
        self.assertEqual(result["latest"], "3.4.2")
        self.assertFalse(result["available"])
        self.assertEqual(result["fetched_at"], 1764700000)

    def test_newer_release_available(self):
        result = labstatus.parse_immich(self.version, {"tag_name": "v3.5.0"})
        self.assertTrue(result["ok"])
        self.assertTrue(result["available"])
        self.assertEqual(result["latest"], "3.5.0")

    def test_missing_release_not_ok(self):
        result = labstatus.parse_immich(self.version, None)
        self.assertFalse(result["ok"])
        self.assertFalse(result["available"])
        self.assertIsNone(result["latest"])

    def test_missing_version_not_ok(self):
        result = labstatus.parse_immich(None, {"tag_name": "v3.5.0"})
        self.assertFalse(result["ok"])
        self.assertIsNone(result["current"])
        self.assertFalse(result["available"])

    def test_unparseable_parts_not_ok(self):
        result = labstatus.parse_immich(
            {"major": 3, "minor": None, "patch": 2}, {"tag_name": "v3.5.0"}
        )
        self.assertFalse(result["ok"])
        self.assertIsNone(result["current"])

    def test_expected_keys(self):
        result = labstatus.parse_immich(None, None)
        self.assertEqual(
            set(result),
            {"ok", "fetched_at", "current", "latest", "available"},
        )


if __name__ == "__main__":
    unittest.main()
