"""Resource policy controls only; not a clean-host Mainnet installation test."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("resources", Path(__file__).with_name("check_mainnet_resources.py"))
resources = importlib.util.module_from_spec(spec)
spec.loader.exec_module(resources)


class ResourcePolicyTests(unittest.TestCase):
    def test_sufficient_selected_envelope_does_not_claim_installation(self):
        report = resources.assess({"MemTotal": 8 * resources.GIB, "MemAvailable": 7 * resources.GIB},
                                  60 * resources.GIB, 20 * resources.GIB)
        self.assertEqual(report["status"], "within_selected_resource_envelope")
        for flag in ("installation_performed", "synchronization_verified", "validator_admission_verified", "rewards_verified"):
            self.assertIs(report[flag], False)

    def test_actual_small_host_is_rejected(self):
        report = resources.assess({"MemTotal": 1008193536, "MemAvailable": 517632000},
                                  5479665664, 19324032386)
        self.assertEqual(report["status"], "resources_insufficient")
        self.assertEqual(len(report["insufficient"]), 3)

    def test_missing_values_are_unavailable_not_zero_or_success(self):
        for memory, disk in (({}, 100 * resources.GIB), ({"MemTotal": 8 * resources.GIB}, 100 * resources.GIB),
                             ({"MemTotal": 8 * resources.GIB, "MemAvailable": 7 * resources.GIB}, None)):
            with self.subTest(memory=memory, disk=disk):
                report = resources.assess(memory, disk, resources.GIB)
                self.assertEqual(report["status"], "resources_unknown")
                self.assertTrue(report["unavailable_measurements"])

    def test_measured_zero_is_insufficient_not_unknown(self):
        report = resources.assess({"MemTotal": 0, "MemAvailable": 0}, 0, resources.GIB)
        self.assertEqual(report["status"], "resources_insufficient")
        self.assertFalse(report["unavailable_measurements"])

    def test_disk_reserve_and_copy_count_are_not_omitted(self):
        memory = {"MemTotal": 8 * resources.GIB, "MemAvailable": 7 * resources.GIB}
        payload = 20 * resources.GIB
        exact = payload * 2 + resources.DISK_RESERVE
        self.assertEqual(resources.assess(memory, exact, payload, 2)["status"], "within_selected_resource_envelope")
        self.assertIn("disk_cannot_hold_staging_copy_and_reserve",
                      resources.assess(memory, exact - 1, payload, 2)["insufficient"])

    def test_memory_budget_requires_os_headroom_and_current_availability(self):
        for total, available in ((resources.MEMORY_BUDGET, resources.MEMORY_BUDGET),
                                 (8 * resources.GIB, resources.MEMORY_BUDGET - 1)):
            report = resources.assess({"MemTotal": total, "MemAvailable": available}, 100 * resources.GIB, resources.GIB)
            self.assertEqual(report["status"], "resources_insufficient")

    def test_unknown_types_cannot_silently_pass(self):
        for value in (True, "8589934592", -1):
            self.assertEqual(resources.assess({"MemTotal": value, "MemAvailable": value}, value, resources.GIB)["status"],
                             "resources_unknown")

    def test_invalid_size_and_copy_inputs_fail(self):
        for payload, copies in ((0, 1), (-1, 1), (True, 1), (1, 0), (1, 4), (1, True)):
            with self.subTest(payload=payload, copies=copies), self.assertRaises(ValueError):
                resources.assess({}, None, payload, copies)


if __name__ == "__main__":
    unittest.main()
