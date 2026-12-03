# AMORYG GUARDIAN AI

Android anti-gambling protection app. Private development repository.

## Current status
Early development. The current build pipeline and hostname-analysis engine are being validated. This is not yet a functioning device-wide blocker.

## Design principles
- Kotlin Android app; no root required.
- Modular detection, policy, data, protection, and UI layers.
- A domain found on an external directory is a **candidate**, never an automatic block.
- Only an explicitly verified and blocked record may trigger a block decision.
- Privacy-first: no browsing-content upload by default.
- No claim of complete HTTPS page inspection.
- Android allows only one active VPN service per user/profile. A local VPN blocker cannot run concurrently with v2rayNG as a second VPN.

## Domain intelligence
The intelligence pipeline combines independent feeds while preserving category and provenance:
- **HaGeZi Gambling Medium**: dedicated gambling-domain blocklist; imported as candidates, not active blocks.
- **Block List Project – Gambling**: maintained gambling category with upstream monitoring and validation.
- **OpenPhish**: verified phishing URL feed.
- **PhishTank**: verified and online phishing database (optional application key).
- **URLhaus**: malware URL feed (optional abuse.ch Auth-Key).

The scheduled workflow runs daily and on pushes to `main`. It writes a normalized, deduplicated gzip JSON snapshot and a compact summary, uploads an Actions artifact, and refreshes the private `domain-intel-latest` GitHub Release. The full database is deliberately not committed to Git because the combined feed is large. All imported records are **CANDIDATE**; phishing and malware indicators are labeled separately from gambling. No feed can automatically mark a domain BLOCKED.

The Android app now has an on-demand updater for the two public gambling feeds (HaGeZi and Block List Project). It stores normalized candidates in an indexed local SQLite database. The Safe Browser checks that database and shows a warning/quarantine for matches. The DNS prototype can issue a warning notification when it observes a matching hostname. Imported candidates and heuristic signals are never hard-blocked; only a domain explicitly placed in the user's blocked list is blocked. Feed refresh requires internet access and is not yet scheduled in the background.

The previously reported 385,234 figure was the raw record total from an earlier pipeline run, not a verified unique-domain count and not a count of domains already installed in the app. The in-app database starts empty until the user refreshes the feeds.

Optional repository Actions secrets:
- `URLHAUS_AUTH_KEY`: free community API key from abuse.ch.
- `PHISHTANK_APP_KEY`: PhishTank application key. Without it, the automated bulk feed is not requested.

The ingestion tool uses only Python's standard library and has offline parser tests under `tools/domain-intel`. The app updater currently imports gambling feeds only; OpenPhish, URLhaus, and PhishTank remain in the server-side pipeline and are not yet integrated into the Android risk engine. The Bakht directory is not currently ingested. Google Safe Browsing is reserved for a future URL-lookup integration; it is not a downloadable gambling-domain list.

## Build
GitHub Actions runs the Android debug build and uploads the APK artifact when successful.

## Release acceptance criteria
- Clean CI build and passing unit tests.
- Domain normalization and policy tests.
- Working, user-visible protection controls and transparent permission handling.
- Real-device tests on Android 16 / HyperOS, including v2rayNG coexistence limitations.
- False-positive review and recovery/allowlist flow.

## Limitations
A normal Android app cannot inspect arbitrary HTTPS page content without browser integration or risky TLS interception. Accessibility-based detection is not universal. A second VpnService cannot coexist with v2rayNG. These are platform constraints, not bugs that can be solved by claiming full coverage.
