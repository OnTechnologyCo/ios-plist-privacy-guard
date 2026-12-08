# Live Market & Policy Verification Report — iOS Plist & Privacy Guard

- **Cycle:** 99 (2026-12-09 KST)
- **Domain Slug:** `ios-plist-privacy-manifest-auditor`
- **Status:** Stage 1 Scaffolding & Core Engine Verified

## 1. Live Browser Verification Sources
Verified via built-in browser (`AGENTCLIHUB_BROWSER_CLI`) on 2026-12-09:
1. **Apple Developer Documentation — Privacy Manifest Files** (`https://developer.apple.com/documentation/bundleresources/privacy-manifest-files`)
   - Confirmed mandatory `PrivacyInfo.xcprivacy` structure (`NSPrivacyTracking`, `NSPrivacyTrackingDomains`, `NSPrivacyCollectedDataTypes`, `NSPrivacyAccessedAPITypes` with Required Reason API codes) enforced by App Store Connect (`ITMS-91053` / `ITMS-91055`).
2. **Apple Developer Documentation — Preventing Insecure Network Connections (ATS)** (`https://developer.apple.com/documentation/security/preventing-insecure-network-connections`)
   - Confirmed App Transport Security (ATS) policies prohibiting global `NSAllowsArbitraryLoads=true` and weak TLS versions (`< TLSv1.2`), aligned with OWASP `MASVS-NETWORK` (`MASTG-TEST-0322`).

## 2. Product Positioning & 8 Apple App Store & OWASP MASVS Rules
**iOS Plist & Privacy Guard** is a zero-dependency Python (`plistlib`) CLI + 100% client-side auditor for `Info.plist` and `PrivacyInfo.xcprivacy`:
- `IOS-001` (CRITICAL): `NSAllowsArbitraryLoads = true` global ATS disablement (`MASTG-TEST-0322`)
- `IOS-002` (HIGH): Weak ATS `NSExceptionDomains` (`NSExceptionAllowsInsecureHTTPLoads` or `< TLSv1.2`)
- `IOS-003` (HIGH): `UIFileSharingEnabled = true` / `LSSupportsOpeningDocumentsInPlace = true` storage exposure
- `IOS-004` (HIGH): Empty or placeholder `NS*UsageDescription` strings (App Store rejection)
- `IOS-005` (MEDIUM): Excessive `LSApplicationQueriesSchemes` (`> 10` schemes)
- `IOS-006` (CRITICAL): Missing `PrivacyInfo.xcprivacy` or missing required root keys (`ITMS-91055`)
- `IOS-007` (HIGH): `NSPrivacyAccessedAPITypes` entry with empty `NSPrivacyAccessedAPITypeReasons` (`ITMS-91053`)
- `IOS-008` (HIGH): `NSPrivacyTracking = true` without `NSPrivacyTrackingDomains` or `NSUserTrackingUsageDescription` (ATT mismatch)

## 3. Zero-Cost Online Distribution & Monetization Path
- **Free Open-Core Distribution (Cycle 100):** GitHub Public Repo (`OnTechnologyCo/ios-plist-privacy-guard`), GitHub Release ZIP, and 100% client-side GitHub Pages `Info.plist` & `PrivacyInfo.xcprivacy` Auditor.
- **Monetization:** Open-core freemium (GitHub Sponsors / Gumroad Pro iOS Release Pack: Xcode `.xcarchive` / `.ipa` third-party SDK privacy manifest aggregator, Fastlane/GitHub Actions pre-submission blocker, and App Store Connect nutrition-label verifier).
