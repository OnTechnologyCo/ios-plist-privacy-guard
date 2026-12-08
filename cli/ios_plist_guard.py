#!/usr/bin/env python3
"""iOS Plist & Privacy Guard — Zero-Dependency Apple Info.plist & PrivacyInfo.xcprivacy Auditor."""

from __future__ import annotations

import argparse
import json
import plistlib
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional


SEVERITY_PENALTY = {
    "CRITICAL": 20,
    "HIGH": 15,
    "MEDIUM": 10,
    "LOW": 5,
}

PLACEHOLDER_RE = re.compile(r"^\s*(todo|tbd|placeholder|test|desc|reason|needed)\s*$", re.IGNORECASE)


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    remediation: str


def load_plist_bytes(data: bytes) -> Dict[str, Any]:
    obj = plistlib.loads(data)
    if not isinstance(obj, dict):
        raise ValueError("Root plist object must be a <dict>")
    return obj


def audit_ios_plists(
    info_plist: Optional[Dict[str, Any]] = None,
    privacy_plist: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    findings: List[Finding] = []
    info = info_plist or {}
    priv = privacy_plist

    if info:
        ats = info.get("NSAppTransportSecurity")
        if isinstance(ats, dict):
            # IOS-001: NSAllowsArbitraryLoads
            if ats.get("NSAllowsArbitraryLoads") is True:
                findings.append(
                    Finding(
                        rule_id="IOS-001",
                        severity="CRITICAL",
                        category="ATS / MASVS-NETWORK",
                        message="NSAppTransportSecurity.NSAllowsArbitraryLoads is true (globally disables HTTPS/ATS enforcement).",
                        remediation="Set NSAllowsArbitraryLoads to false and scope legacy endpoints via NSExceptionDomains.",
                    )
                )

            # IOS-002: Weak NSExceptionDomains
            exc_domains = ats.get("NSExceptionDomains")
            weak_domains: List[str] = []
            if isinstance(exc_domains, dict):
                for domain, cfg in exc_domains.items():
                    if not isinstance(cfg, dict):
                        continue
                    if cfg.get("NSExceptionAllowsInsecureHTTPLoads") is True:
                        weak_domains.append(f"{domain} (insecure HTTP)")
                    min_tls = str(cfg.get("NSExceptionMinimumTLSVersion") or "")
                    if min_tls in {"TLSv1.0", "TLSv1.1"}:
                        weak_domains.append(f"{domain} ({min_tls})")
            if weak_domains:
                findings.append(
                    Finding(
                        rule_id="IOS-002",
                        severity="HIGH",
                        category="ATS Exception Domains",
                        message=f"Weak ATS exception domain(s): {', '.join(weak_domains[:4])}.",
                        remediation="Upgrade exception domains to HTTPS with TLSv1.2+ and remove NSExceptionAllowsInsecureHTTPLoads.",
                    )
                )

        # IOS-003: UIFileSharingEnabled / LSSupportsOpeningDocumentsInPlace
        if info.get("UIFileSharingEnabled") is True or info.get("LSSupportsOpeningDocumentsInPlace") is True:
            findings.append(
                Finding(
                    rule_id="IOS-003",
                    severity="HIGH",
                    category="MASVS-STORAGE",
                    message="UIFileSharingEnabled or LSSupportsOpeningDocumentsInPlace is true, exposing app Documents to external file browsers.",
                    remediation="Set UIFileSharingEnabled to false unless user-facing document sharing is an explicit app feature.",
                )
            )

        # IOS-004: Empty or placeholder NS*UsageDescription
        bad_usage: List[str] = []
        for k, v in info.items():
            if k.startswith("NS") and k.endswith("UsageDescription"):
                s = str(v or "").strip()
                if len(s) < 12 or PLACEHOLDER_RE.match(s):
                    bad_usage.append(k)
        if bad_usage:
            findings.append(
                Finding(
                    rule_id="IOS-004",
                    severity="HIGH",
                    category="App Store Review",
                    message=f"Empty or placeholder privacy usage description(s): {', '.join(bad_usage[:4])}.",
                    remediation="Provide clear, specific user-facing purpose strings (>=12 chars) for every NS*UsageDescription key.",
                )
            )

        # IOS-005: Excessive LSApplicationQueriesSchemes
        schemes = info.get("LSApplicationQueriesSchemes")
        if isinstance(schemes, list) and len(schemes) > 10:
            findings.append(
                Finding(
                    rule_id="IOS-005",
                    severity="MEDIUM",
                    category="Privacy / Fingerprinting",
                    message=f"LSApplicationQueriesSchemes declares {len(schemes)} URL schemes (>10 increases fingerprinting & review scrutiny).",
                    remediation="Trim LSApplicationQueriesSchemes strictly to required third-party app integrations.",
                )
            )

    # IOS-006: PrivacyInfo.xcprivacy presence & required keys
    if priv is None or not isinstance(priv, dict) or (
        "NSPrivacyTracking" not in priv or "NSPrivacyAccessedAPITypes" not in priv
    ):
        findings.append(
            Finding(
                rule_id="IOS-006",
                severity="CRITICAL",
                category="Apple Privacy Manifest (ITMS-91055)",
                message="Missing PrivacyInfo.xcprivacy or required keys (NSPrivacyTracking, NSPrivacyAccessedAPITypes).",
                remediation="Include PrivacyInfo.xcprivacy in your app bundle with NSPrivacyTracking and NSPrivacyAccessedAPITypes.",
            )
        )
    else:
        # IOS-007: NSPrivacyAccessedAPITypes entries missing reasons
        api_types = priv.get("NSPrivacyAccessedAPITypes")
        missing_reasons: List[str] = []
        if isinstance(api_types, list):
            for idx, entry in enumerate(api_types):
                if not isinstance(entry, dict):
                    continue
                api_name = str(entry.get("NSPrivacyAccessedAPIType") or f"entry[{idx}]")
                reasons = entry.get("NSPrivacyAccessedAPITypeReasons")
                if not isinstance(reasons, list) or len(reasons) == 0:
                    missing_reasons.append(api_name)
        if missing_reasons:
            findings.append(
                Finding(
                    rule_id="IOS-007",
                    severity="HIGH",
                    category="Required Reason API (ITMS-91053)",
                    message=f"{len(missing_reasons)} Required Reason API entry(ies) lack NSPrivacyAccessedAPITypeReasons: {', '.join(missing_reasons[:4])}.",
                    remediation="Declare valid Apple-approved reason codes (e.g., CA92.1, C617.1) in NSPrivacyAccessedAPITypeReasons.",
                )
            )

        # IOS-008: ATT tracking mismatch
        if priv.get("NSPrivacyTracking") is True:
            domains = priv.get("NSPrivacyTrackingDomains")
            has_domains = isinstance(domains, list) and len(domains) > 0
            has_att_prompt = bool(str(info.get("NSUserTrackingUsageDescription") or "").strip())
            if not has_domains or (info and not has_att_prompt):
                findings.append(
                    Finding(
                        rule_id="IOS-008",
                        severity="HIGH",
                        category="App Tracking Transparency",
                        message="NSPrivacyTracking is true but NSPrivacyTrackingDomains is empty or Info.plist lacks NSUserTrackingUsageDescription.",
                        remediation="List all tracking domains in NSPrivacyTrackingDomains and add NSUserTrackingUsageDescription in Info.plist.",
                    )
                )

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 10) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 85 and not any(f.severity == "CRITICAL" for f in findings):
        grade = "APPSTORE_READY"
    elif score >= 50:
        grade = "NEEDS_FIXES"
    else:
        grade = "REJECTION_RISK"

    return {
        "bundleId": str(info.get("CFBundleIdentifier") or "unknown"),
        "score": score,
        "grade": grade,
        "findingCount": len(findings),
        "findings": [asdict(f) for f in findings],
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="iOS Plist & Privacy Guard — Apple Info.plist & PrivacyInfo.xcprivacy Auditor"
    )
    parser.add_argument("--info", dest="info_file", help="Path to Info.plist")
    parser.add_argument("--privacy", dest="privacy_file", help="Path to PrivacyInfo.xcprivacy")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")
    parser.add_argument("--min-score", type=int, default=85, help="Minimum passing score (default: 85)")
    args = parser.parse_args(argv)

    if not args.info_file and not args.privacy_file:
        print("Error: provide at least --info or --privacy", file=sys.stderr)
        return 2

    info_obj = load_plist_bytes(Path(args.info_file).read_bytes()) if args.info_file else None
    priv_obj = load_plist_bytes(Path(args.privacy_file).read_bytes()) if args.privacy_file else None

    report = audit_ios_plists(info_obj, priv_obj)

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"iOS Plist & Privacy Guard — {report['bundleId']}")
        print(f"Score: {report['score']}/100 ({report['grade']}) | Findings: {report['findingCount']}")
        if not report["findings"]:
            print("PASS: Info.plist & PrivacyInfo.xcprivacy satisfy all 8 App Store & OWASP MASVS checks.")
        else:
            for f in report["findings"]:
                print(f"  [{f['severity']}] {f['rule_id']} ({f['category']}): {f['message']}")
                print(f"      Fix: {f['remediation']}")

    return 0 if report["score"] >= args.min_score else 1


if __name__ == "__main__":
    raise SystemExit(main())
