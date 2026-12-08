# iOS Plist & Privacy Guard

**Zero-Dependency Apple `Info.plist` & `PrivacyInfo.xcprivacy` App Store Connect & OWASP MASVS Auditor.**

- **Live Privacy-Safe Web Auditor (100% Client-Side):** https://ontechnologyco.github.io/ios-plist-privacy-guard/
- **Release ZIP:** https://github.com/OnTechnologyCo/ios-plist-privacy-guard/releases/tag/v1.0.0

## Why iOS Plist & Privacy Guard?
App Store Connect rejects submissions automatically (`ITMS-91053` / `ITMS-91055`) when `PrivacyInfo.xcprivacy` omits Required Reason API codes, ATT tracking declarations mismatch `Info.plist`, or `NSAllowsArbitraryLoads=true` disables App Transport Security (OWASP `MASTG-TEST-0322`). `ios-plist-privacy-guard` audits both XML plists in milliseconds with zero external dependencies.

## 8 Apple App Store & OWASP MASVS Rules
| Rule | Severity | Category | Check |
|---|---|---|---|
| `IOS-001` | CRITICAL | ATS / MASVS-NETWORK | `NSAllowsArbitraryLoads = true` global ATS bypass |
| `IOS-002` | HIGH | ATS Exceptions | `NSExceptionAllowsInsecureHTTPLoads` or `< TLSv1.2` |
| `IOS-003` | HIGH | MASVS-STORAGE | `UIFileSharingEnabled` / `LSSupportsOpeningDocumentsInPlace` |
| `IOS-004` | HIGH | App Store Review | Empty or placeholder `NS*UsageDescription` strings |
| `IOS-005` | MEDIUM | Privacy | Excessive `LSApplicationQueriesSchemes` (`>10` schemes) |
| `IOS-006` | CRITICAL | Privacy Manifest | Missing `PrivacyInfo.xcprivacy` or required keys (`ITMS-91055`) |
| `IOS-007` | HIGH | Required Reason API | Empty `NSPrivacyAccessedAPITypeReasons` (`ITMS-91053`) |
| `IOS-008` | HIGH | ATT Tracking | `NSPrivacyTracking = true` without domains or ATT prompt |

## Quickstart (CLI)
```bash
python cli/ios_plist_guard.py --info samples/hardened_Info.plist --privacy samples/hardened_PrivacyInfo.xcprivacy
python cli/ios_plist_guard.py --info samples/vulnerable_Info.plist --privacy samples/vulnerable_PrivacyInfo.xcprivacy --json
```

## Run Tests
```bash
python -m unittest discover -v
```

## License
MIT
