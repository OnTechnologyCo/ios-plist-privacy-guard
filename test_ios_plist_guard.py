import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "cli"))

import ios_plist_guard  # noqa: E402


class TestIosPlistGuard(unittest.TestCase):
    def test_hardened_plists_score_100(self) -> None:
        info = ios_plist_guard.load_plist_bytes((ROOT / "samples" / "hardened_Info.plist").read_bytes())
        priv = ios_plist_guard.load_plist_bytes((ROOT / "samples" / "hardened_PrivacyInfo.xcprivacy").read_bytes())
        report = ios_plist_guard.audit_ios_plists(info, priv)
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "APPSTORE_READY")
        self.assertEqual(report["findingCount"], 0)

    def test_vulnerable_plists_catch_7_rules(self) -> None:
        info = ios_plist_guard.load_plist_bytes((ROOT / "samples" / "vulnerable_Info.plist").read_bytes())
        priv = ios_plist_guard.load_plist_bytes((ROOT / "samples" / "vulnerable_PrivacyInfo.xcprivacy").read_bytes())
        report = ios_plist_guard.audit_ios_plists(info, priv)
        rule_ids = {f["rule_id"] for f in report["findings"]}
        expected = {"IOS-001", "IOS-002", "IOS-003", "IOS-004", "IOS-005", "IOS-007", "IOS-008"}
        self.assertEqual(rule_ids, expected)
        self.assertEqual(report["score"], 0)
        self.assertEqual(report["grade"], "REJECTION_RISK")

    def test_missing_privacy_manifest_triggers_ios_006(self) -> None:
        info = ios_plist_guard.load_plist_bytes((ROOT / "samples" / "hardened_Info.plist").read_bytes())
        report = ios_plist_guard.audit_ios_plists(info, None)
        rule_ids = {f["rule_id"] for f in report["findings"]}
        self.assertEqual(rule_ids, {"IOS-006"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
