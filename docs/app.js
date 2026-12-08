(function () {
  "use strict";

  const SEVERITY_PENALTY = { CRITICAL: 20, HIGH: 15, MEDIUM: 10, LOW: 5 };
  const PLACEHOLDER_RE = /^\s*(todo|tbd|placeholder|test|desc|reason|needed)\s*$/i;

  const VULN_INFO = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<plist version="1.0">',
    "<dict>",
    "  <key>CFBundleIdentifier</key><string>com.acme.legacyios</string>",
    "  <key>NSAppTransportSecurity</key>",
    "  <dict>",
    "    <key>NSAllowsArbitraryLoads</key><true/>",
    "    <key>NSExceptionDomains</key>",
    "    <dict>",
    "      <key>legacy.acme.example</key>",
    "      <dict>",
    "        <key>NSExceptionAllowsInsecureHTTPLoads</key><true/>",
    "        <key>NSExceptionMinimumTLSVersion</key><string>TLSv1.0</string>",
    "      </dict>",
    "    </dict>",
    "  </dict>",
    "  <key>UIFileSharingEnabled</key><true/>",
    "  <key>NSCameraUsageDescription</key><string>TODO</string>",
    "  <key>LSApplicationQueriesSchemes</key>",
    "  <array><string>s1</string><string>s2</string><string>s3</string><string>s4</string><string>s5</string><string>s6</string><string>s7</string><string>s8</string><string>s9</string><string>s10</string><string>s11</string></array>",
    "</dict>",
    "</plist>"
  ].join("\n");

  const VULN_PRIV = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<plist version="1.0">',
    "<dict>",
    "  <key>NSPrivacyTracking</key><true/>",
    "  <key>NSPrivacyTrackingDomains</key><array/>",
    "  <key>NSPrivacyAccessedAPITypes</key>",
    "  <array>",
    "    <dict>",
    "      <key>NSPrivacyAccessedAPIType</key><string>NSPrivacyAccessedAPICategoryUserDefaults</string>",
    "      <key>NSPrivacyAccessedAPITypeReasons</key><array/>",
    "    </dict>",
    "  </array>",
    "</dict>",
    "</plist>"
  ].join("\n");

  const SAFE_INFO = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<plist version="1.0">',
    "<dict>",
    "  <key>CFBundleIdentifier</key><string>com.acme.secureios</string>",
    "  <key>NSAppTransportSecurity</key>",
    "  <dict>",
    "    <key>NSAllowsArbitraryLoads</key><false/>",
    "  </dict>",
    "  <key>UIFileSharingEnabled</key><false/>",
    "  <key>NSCameraUsageDescription</key><string>Camera access is used to scan QR codes during secure login.</string>",
    "  <key>LSApplicationQueriesSchemes</key>",
    "  <array><string>mailto</string></array>",
    "</dict>",
    "</plist>"
  ].join("\n");

  const SAFE_PRIV = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<plist version="1.0">',
    "<dict>",
    "  <key>NSPrivacyTracking</key><false/>",
    "  <key>NSPrivacyTrackingDomains</key><array/>",
    "  <key>NSPrivacyCollectedDataTypes</key><array/>",
    "  <key>NSPrivacyAccessedAPITypes</key>",
    "  <array>",
    "    <dict>",
    "      <key>NSPrivacyAccessedAPIType</key><string>NSPrivacyAccessedAPICategoryUserDefaults</string>",
    "      <key>NSPrivacyAccessedAPITypeReasons</key><array><string>CA92.1</string></array>",
    "    </dict>",
    "  </array>",
    "</dict>",
    "</plist>"
  ].join("\n");

  function parsePlistNode(node) {
    const tag = node.tagName;
    if (tag === "dict") {
      const obj = {};
      const children = Array.from(node.children);
      for (let i = 0; i < children.length; i += 2) {
        if (children[i].tagName === "key" && children[i + 1]) {
          obj[children[i].textContent.trim()] = parsePlistNode(children[i + 1]);
        }
      }
      return obj;
    }
    if (tag === "array") {
      return Array.from(node.children).map(parsePlistNode);
    }
    if (tag === "true") return true;
    if (tag === "false") return false;
    if (tag === "integer") return parseInt(node.textContent.trim(), 10);
    if (tag === "real") return parseFloat(node.textContent.trim());
    return node.textContent;
  }

  function parsePlistXml(xmlText) {
    const trimmed = String(xmlText || "").trim();
    if (!trimmed) return null;
    const parser = new DOMParser();
    const doc = parser.parseFromString(trimmed, "application/xml");
    if (doc.querySelector("parsererror")) {
      throw new Error("Invalid XML plist format");
    }
    const rootDict = doc.querySelector("plist > dict");
    if (!rootDict) throw new Error("Missing <plist><dict> root element");
    return parsePlistNode(rootDict);
  }

  function auditPlists(info, priv) {
    const findings = [];
    const infoObj = info || {};

    if (info && typeof info === "object") {
      const ats = infoObj.NSAppTransportSecurity;
      if (ats && typeof ats === "object") {
        if (ats.NSAllowsArbitraryLoads === true) {
          findings.push({
            rule_id: "IOS-001",
            severity: "CRITICAL",
            category: "ATS / MASVS-NETWORK",
            message: "NSAppTransportSecurity.NSAllowsArbitraryLoads is true (globally disables HTTPS/ATS enforcement).",
            remediation: "Set NSAllowsArbitraryLoads to false and scope legacy endpoints via NSExceptionDomains."
          });
        }
        const exc = ats.NSExceptionDomains;
        const weak = [];
        if (exc && typeof exc === "object") {
          Object.keys(exc).forEach(function (dom) {
            const cfg = exc[dom];
            if (!cfg || typeof cfg !== "object") return;
            if (cfg.NSExceptionAllowsInsecureHTTPLoads === true) weak.push(dom + " (insecure HTTP)");
            if (cfg.NSExceptionMinimumTLSVersion === "TLSv1.0" || cfg.NSExceptionMinimumTLSVersion === "TLSv1.1") {
              weak.push(dom + " (" + cfg.NSExceptionMinimumTLSVersion + ")");
            }
          });
        }
        if (weak.length > 0) {
          findings.push({
            rule_id: "IOS-002",
            severity: "HIGH",
            category: "ATS Exception Domains",
            message: "Weak ATS exception domain(s): " + weak.slice(0, 4).join(", ") + ".",
            remediation: "Upgrade exception domains to HTTPS with TLSv1.2+ and remove NSExceptionAllowsInsecureHTTPLoads."
          });
        }
      }

      if (infoObj.UIFileSharingEnabled === true || infoObj.LSSupportsOpeningDocumentsInPlace === true) {
        findings.push({
          rule_id: "IOS-003",
          severity: "HIGH",
          category: "MASVS-STORAGE",
          message: "UIFileSharingEnabled or LSSupportsOpeningDocumentsInPlace is true, exposing app Documents to external file browsers.",
          remediation: "Set UIFileSharingEnabled to false unless document sharing is an explicit app feature."
        });
      }

      const badUsage = [];
      Object.keys(infoObj).forEach(function (k) {
        if (k.startsWith("NS") && k.endsWith("UsageDescription")) {
          const s = String(infoObj[k] || "").trim();
          if (s.length < 12 || PLACEHOLDER_RE.test(s)) badUsage.push(k);
        }
      });
      if (badUsage.length > 0) {
        findings.push({
          rule_id: "IOS-004",
          severity: "HIGH",
          category: "App Store Review",
          message: "Empty or placeholder privacy usage description(s): " + badUsage.slice(0, 4).join(", ") + ".",
          remediation: "Provide clear, specific user-facing purpose strings (>=12 chars) for every NS*UsageDescription key."
        });
      }

      if (Array.isArray(infoObj.LSApplicationQueriesSchemes) && infoObj.LSApplicationQueriesSchemes.length > 10) {
        findings.push({
          rule_id: "IOS-005",
          severity: "MEDIUM",
          category: "Privacy / Fingerprinting",
          message: "LSApplicationQueriesSchemes declares " + infoObj.LSApplicationQueriesSchemes.length + " URL schemes (>10 increases fingerprinting & review scrutiny).",
          remediation: "Trim LSApplicationQueriesSchemes strictly to required third-party app integrations."
        });
      }
    }

    if (!priv || typeof priv !== "object" || !Object.prototype.hasOwnProperty.call(priv, "NSPrivacyTracking") || !Object.prototype.hasOwnProperty.call(priv, "NSPrivacyAccessedAPITypes")) {
      findings.push({
        rule_id: "IOS-006",
        severity: "CRITICAL",
        category: "Apple Privacy Manifest (ITMS-91055)",
        message: "Missing PrivacyInfo.xcprivacy or required keys (NSPrivacyTracking, NSPrivacyAccessedAPITypes).",
        remediation: "Include PrivacyInfo.xcprivacy with NSPrivacyTracking and NSPrivacyAccessedAPITypes."
      });
    } else {
      const apiTypes = Array.isArray(priv.NSPrivacyAccessedAPITypes) ? priv.NSPrivacyAccessedAPITypes : [];
      const missingReasons = [];
      apiTypes.forEach(function (entry, idx) {
        if (!entry || typeof entry !== "object") return;
        const name = String(entry.NSPrivacyAccessedAPIType || ("entry[" + idx + "]"));
        if (!Array.isArray(entry.NSPrivacyAccessedAPITypeReasons) || entry.NSPrivacyAccessedAPITypeReasons.length === 0) {
          missingReasons.push(name);
        }
      });
      if (missingReasons.length > 0) {
        findings.push({
          rule_id: "IOS-007",
          severity: "HIGH",
          category: "Required Reason API (ITMS-91053)",
          message: missingReasons.length + " Required Reason API entry(ies) lack NSPrivacyAccessedAPITypeReasons: " + missingReasons.slice(0, 4).join(", ") + ".",
          remediation: "Declare valid Apple-approved reason codes (e.g., CA92.1, C617.1) in NSPrivacyAccessedAPITypeReasons."
        });
      }

      if (priv.NSPrivacyTracking === true) {
        const hasDomains = Array.isArray(priv.NSPrivacyTrackingDomains) && priv.NSPrivacyTrackingDomains.length > 0;
        const hasAttPrompt = Boolean(String(infoObj.NSUserTrackingUsageDescription || "").trim());
        if (!hasDomains || (info && !hasAttPrompt)) {
          findings.push({
            rule_id: "IOS-008",
            severity: "HIGH",
            category: "App Tracking Transparency",
            message: "NSPrivacyTracking is true but NSPrivacyTrackingDomains is empty or Info.plist lacks NSUserTrackingUsageDescription.",
            remediation: "List all tracking domains in NSPrivacyTrackingDomains and add NSUserTrackingUsageDescription in Info.plist."
          });
        }
      }
    }

    const penalty = findings.reduce(function (acc, f) {
      return acc + (SEVERITY_PENALTY[f.severity] || 10);
    }, 0);
    const score = Math.max(0, 100 - penalty);
    const hasCritical = findings.some(function (f) { return f.severity === "CRITICAL"; });
    const grade = score >= 85 && !hasCritical ? "APPSTORE_READY" : score >= 50 ? "NEEDS_FIXES" : "REJECTION_RISK";

    return { bundleId: String(infoObj.CFBundleIdentifier || "unknown"), score: score, grade: grade, findings: findings };
  }

  function renderAudit() {
    const banner = document.getElementById("scoreBanner");
    const list = document.getElementById("findingsList");
    const meta = document.getElementById("metaBadge");

    while (list.firstChild) list.removeChild(list.firstChild);

    let report;
    try {
      const info = parsePlistXml(document.getElementById("infoInput").value);
      const priv = parsePlistXml(document.getElementById("privacyInput").value);
      report = auditPlists(info, priv);
    } catch (err) {
      meta.textContent = "Bundle ID: INVALID PLIST";
      banner.className = "score-banner fail";
      banner.textContent = "XML Parse Error: " + err.message;
      return;
    }

    meta.textContent = "Bundle ID: " + report.bundleId;
    banner.className = "score-banner " + (report.grade === "APPSTORE_READY" ? "pass" : report.grade === "NEEDS_FIXES" ? "warn" : "fail");
    banner.textContent = "App Store & MASVS Score: " + report.score + "/100 (" + report.grade + ") · " + report.findings.length + " finding(s)";

    if (report.findings.length === 0) {
      const li = document.createElement("li");
      li.className = "finding-item";
      li.textContent = "PASS: All 8 Apple App Store Connect & OWASP MASVS checks satisfied.";
      list.appendChild(li);
      return;
    }

    report.findings.forEach(function (f) {
      const li = document.createElement("li");
      li.className = "finding-item";

      const head = document.createElement("div");
      head.className = "finding-head";

      const sev = document.createElement("span");
      sev.className = "sev sev-" + f.severity;
      sev.textContent = f.severity;

      const title = document.createElement("span");
      title.textContent = f.rule_id + " · " + f.category;

      head.appendChild(sev);
      head.appendChild(title);

      const msg = document.createElement("p");
      msg.className = "finding-msg";
      msg.textContent = f.message;

      const fix = document.createElement("p");
      fix.className = "finding-fix";
      fix.textContent = "Fix: " + f.remediation;

      li.appendChild(head);
      li.appendChild(msg);
      li.appendChild(fix);
      list.appendChild(li);
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    const infoInput = document.getElementById("infoInput");
    const privInput = document.getElementById("privacyInput");

    document.getElementById("auditBtn").addEventListener("click", renderAudit);
    document.getElementById("loadVulnerableBtn").addEventListener("click", function () {
      infoInput.value = VULN_INFO;
      privInput.value = VULN_PRIV;
      renderAudit();
    });
    document.getElementById("loadHardenedBtn").addEventListener("click", function () {
      infoInput.value = SAFE_INFO;
      privInput.value = SAFE_PRIV;
      renderAudit();
    });

    infoInput.value = VULN_INFO;
    privInput.value = VULN_PRIV;
    renderAudit();
  });
})();
