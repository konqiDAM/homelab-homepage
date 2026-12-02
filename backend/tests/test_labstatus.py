"""Unit tests for the pure update parsers in labstatus."""

import time
import unittest
from unittest import mock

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

    def test_real_nested_health_details_shape(self):
        # Actual Menux /api/health/details payload: counters live under
        # details.updates while checked_at is the root timestamp.
        payload = {
            "details": {
                "cpu": {"cores": 8},
                "updates": {
                    "checks": [],
                    "count": 4,
                    "days_since_update": 3,
                    "kernel_count": 1,
                    "pve_count": 2,
                    "security_count": 1,
                    "status": "WARNING",
                },
                "vms": [],
            },
            "overall": "WARNING",
            "summary": "4 updates available",
            "timestamp": "2026-12-02T16:40:19.423470",
        }
        result = labstatus.parse_host_updates(payload)
        self.assertTrue(result["ok"])
        self.assertEqual(result["checked_at"], "2026-12-02T16:40:19.423470")
        self.assertEqual(result["status"], "WARNING")
        self.assertEqual(result["count"], 4)
        self.assertEqual(result["security_count"], 1)
        self.assertEqual(result["kernel_count"], 1)
        self.assertEqual(result["pve_count"], 2)

    def test_nested_shape_without_updates_not_ok(self):
        result = labstatus.parse_host_updates(
            {"details": {"vms": []}, "timestamp": 1764700000}
        )
        self.assertFalse(result["ok"])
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


class BuildUpdatesTests(unittest.TestCase):
    details = {
        "updates": {
            "count": 3,
            "status": "WARNING",
            "security_count": 1,
            "kernel_count": 0,
            "pve_count": 2,
        },
        "timestamp": 1764700000,
    }
    version = {"major": 3, "minor": 4, "patch": 2}

    def test_valid_details_sets_host_ok_and_keeps_pve_state(self):
        result = labstatus.build_updates(
            self.details,
            {"stable": True, "stable_version": "1.2.9"},
            {"state": "running", "started_at": 1764700000},
            self.version,
            {"tag_name": "v3.5.0"},
        )
        self.assertTrue(result["host"]["ok"])
        self.assertEqual(result["host"]["status"], "WARNING")
        self.assertEqual(result["host"]["count"], 3)
        pve = result["services"]["pve"]
        self.assertTrue(pve["ok"])
        self.assertEqual(pve["state"], "running")
        self.assertEqual(pve["count"], 3)
        self.assertTrue(pve["update_available"])
        self.assertTrue(result["services"]["proxmenux"]["ok"])
        self.assertTrue(result["services"]["proxmenux"]["reported"])
        self.assertTrue(result["services"]["immich"]["ok"])
        self.assertTrue(result["services"]["immich"]["available"])

    def test_missing_details_never_marks_host_ok(self):
        result = labstatus.build_updates(
            None, None, {"state": "idle"}, None, None
        )
        self.assertFalse(result["host"]["ok"])
        self.assertIsNone(result["host"]["count"])
        pve = result["services"]["pve"]
        self.assertTrue(pve["ok"])
        self.assertEqual(pve["state"], "idle")
        self.assertIsNone(pve["update_available"])
        self.assertIsNone(pve["count"])

    def test_failed_external_sources_leave_host_untouched(self):
        result = labstatus.build_updates(self.details, None, None, None, None)
        self.assertTrue(result["host"]["ok"])
        self.assertEqual(result["host"]["count"], 3)
        self.assertFalse(result["services"]["immich"]["ok"])
        self.assertFalse(result["services"]["proxmenux"]["ok"])

    def test_zero_count_is_not_update_available(self):
        details = {
            "updates": {"count": 0, "status": "OK"},
            "timestamp": 1764700000,
        }
        result = labstatus.build_updates(details, None, None, None, None)
        self.assertTrue(result["host"]["ok"])
        self.assertFalse(result["services"]["pve"]["update_available"])
        self.assertEqual(result["services"]["pve"]["count"], 0)

    def test_ok_without_count_is_unknown(self):
        details = {"updates": {"status": "OK"}, "timestamp": 1764700000}
        result = labstatus.build_updates(details, None, None, None, None)
        self.assertTrue(result["host"]["ok"])
        self.assertIsNone(result["services"]["pve"]["update_available"])

    def test_fetched_at_is_a_single_timestamp(self):
        result = labstatus.build_updates(
            self.details, {}, {}, self.version, {"tag_name": "v3.4.2"}
        )
        stamps = {
            result["services"][name]["fetched_at"]
            for name in ("proxmenux", "immich", "pve")
        }
        self.assertEqual(len(stamps), 1)
        self.assertGreater(next(iter(stamps)), 0)

    def test_immich_fetched_at_uses_actual_fetch_time(self):
        result = labstatus.build_updates(
            self.details, None, None, self.version, {"tag_name": "v3.4.2"},
            immich_fetched_at=1764000000, github_fetched_at=1764700000,
        )
        # The older cached half is the honest "as of" time.
        self.assertEqual(
            result["services"]["immich"]["fetched_at"], 1764000000
        )

    def test_immich_fetched_at_falls_back_to_rebuild_time(self):
        result = labstatus.build_updates(
            self.details, None, None, self.version, {"tag_name": "v3.4.2"}
        )
        self.assertGreater(result["services"]["immich"]["fetched_at"], 0)

    def test_legacy_keys_are_gone(self):
        result = labstatus.build_updates(None, None, None, None, None)
        self.assertEqual(set(result), {"host", "services"})
        self.assertEqual(
            set(result["services"]), {"proxmenux", "immich", "pve"}
        )
        for legacy in ("proxmenux", "pve_update", "health_update_errors"):
            self.assertNotIn(legacy, result)


class ExternalFetchTests(unittest.TestCase):
    def setUp(self):
        labstatus._EXTERNAL_CACHE.clear()
        labstatus._EXTERNAL_CACHE_AT.clear()
        labstatus._EXTERNAL_FAILED_AT.clear()

    def tearDown(self):
        labstatus._EXTERNAL_CACHE.clear()
        labstatus._EXTERNAL_CACHE_AT.clear()
        labstatus._EXTERNAL_FAILED_AT.clear()

    def test_success_is_cached_across_calls(self):
        payload = {"major": 3, "minor": 4, "patch": 2}
        with mock.patch.object(
            labstatus, "_http_get_external", return_value=payload
        ) as getter:
            first = labstatus.fetch_immich_version()
            second = labstatus.fetch_immich_version()
        self.assertEqual(first, payload)
        self.assertEqual(second, payload)
        self.assertEqual(getter.call_count, 1)

    def test_failure_is_never_cached_as_success(self):
        with mock.patch.object(
            labstatus, "_http_get_external", return_value=None
        ) as getter:
            self.assertIsNone(labstatus.fetch_immich_version())
            self.assertIsNone(labstatus.fetch_immich_version())
        # First call probes, the failure backoff suppresses the immediate retry.
        self.assertEqual(getter.call_count, 1)
        self.assertNotIn("immich_version", labstatus._EXTERNAL_CACHE)

    def test_github_uses_vendor_accept_header(self):
        release = {"tag_name": "v3.5.0"}
        with mock.patch.object(
            labstatus, "_http_get_external", return_value=release
        ) as getter:
            self.assertEqual(labstatus.fetch_github_latest(), release)
        args, kwargs = getter.call_args
        self.assertEqual(args[0], labstatus.GITHUB_LATEST_URL)
        self.assertEqual(
            kwargs["headers"]["Accept"], "application/vnd.github+json"
        )

    def test_immich_url_is_fixed_http_host(self):
        with mock.patch.object(
            labstatus, "_http_get_external", return_value={"major": 3}
        ) as getter:
            labstatus.fetch_immich_version()
        self.assertEqual(
            getter.call_args[0][0],
            "http://192.168.1.17:2283/api/server/version",
        )

    def test_cached_payload_keeps_its_fetch_time(self):
        payload = {"major": 3, "minor": 4, "patch": 2}
        with mock.patch.object(
            labstatus, "_http_get_external", return_value=payload
        ):
            labstatus.fetch_immich_version()
            first = labstatus._external_fetched_at("immich_version")
            time.sleep(0.02)
            labstatus.fetch_immich_version()
            second = labstatus._external_fetched_at("immich_version")
        self.assertIsNotNone(first)
        self.assertEqual(first, second)
        self.assertLess(first, time.time())


if __name__ == "__main__":
    unittest.main()
