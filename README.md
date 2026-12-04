# AMORYG GUARDIAN AI

Android anti-gambling protection app. Public development repository; not yet a production release.

## Current status
Early prototype. The app has a local IPv4/UDP DNS filtering tunnel, an on-demand domain-intelligence updater, and a hostname-aware safe browser. Device-wide coverage and real-device validation are still incomplete.

## Design principles
- Kotlin Android app; no root required.
- Modular detection, policy, data, protection, and UI layers.
- A domain found on an external directory is a **candidate**, never an automatic block.
- Only an explicitly verified and blocked record may trigger a block decision.
- Privacy-first: no browsing-content upload by default.
- No claim of complete HTTPS page inspection.
- DNS upstream requests use DNS-over-HTTPS (Cloudflare, then Google); there is no plaintext DNS fallback.
- WebView Safe Browsing stays enabled, certificate errors are rejected, mixed content is disabled, and file/content access is off.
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

The ingestion tool uses only Python's standard library and has offline parser tests under `tools/domain-intel`. The app updater currently imports gambling feeds only; OpenPhish, URLhaus, and PhishTank remain in the server-side pipeline and are not yet integrated into the Android risk engine. The Bakht directory is not currently ingested. Google Safe Browsing is enabled inside the Safe Browser for known web threats; it is not a downloadable gambling-domain list.

## DNS transport and browser safeguards
The local VPN tunnel only accepts IPv4 UDP DNS packets addressed to its private DNS gateway. Explicitly blocked domains receive NXDOMAIN. Allowed DNS questions are forwarded through DNS-over-HTTPS to Cloudflare (cloudflare-dns.com, bootstrapped to 1.1.1.1) and then Google (dns.google, bootstrapped to 8.8.8.8) using normal TLS certificate/hostname verification. If both encrypted resolvers fail, the app returns SERVFAIL; it does not downgrade to plaintext DNS.

The Safe Browser keeps Google Safe Browsing enabled, cancels TLS certificate errors, disallows mixed content and file/content URL access, and does not expose a JavaScript-to-native bridge. JavaScript remains enabled for ordinary website compatibility. This browser checks navigations and hostnames; it does not inspect arbitrary HTTPS page contents.

## Google Play readiness
The app targets Android 16 (API 36). The current workflow produces a debug APK only; the release build is not configured with a release signing key and is not a Play-ready release. A production submission still requires a properly signed Android App Bundle, a privacy policy and Data safety declarations, a clear VPN disclosure, Play policy review, and real-device/pre-launch testing. No source change can guarantee that Play Protect will never show a warning for a sideloaded or unfamiliar APK.

## Open-source references
Architecture and UX research included:
- [TacUNS Personal Firewall](https://github.com/Tacuns/personalfirewallTacuns) — Apache-2.0; local DNS firewall, transparent limitations and app-lock concepts.
- [Cloak](https://github.com/shershahx/cloak) — MIT; DNS-only local VPN architecture and privacy-first dashboard.
- [Bloki](https://github.com/ordenada/bloki) — GPL-3.0; DNS-over-HTTPS forwarding architecture.
- [SelfLock](https://github.com/EtashTyagi/SelfLock) — MIT; self-lock and access-control UX.

These repositories were used as design/architecture references only; no source files were copied into this project. Their licenses must be respected before any future code reuse.

## Build
GitHub Actions runs parser tests, Android unit tests and a debug APK build. The APK artifact is uploaded only when the complete build succeeds.

## Release acceptance criteria
- Clean CI build and passing unit tests.
- Domain normalization and policy tests.
- Working, user-visible protection controls and transparent permission handling.
- Real-device tests on Android 16 / HyperOS, including v2rayNG coexistence limitations.
- False-positive review and recovery/allowlist flow.

## Limitations
A normal Android app cannot inspect arbitrary HTTPS page content without browser integration or risky TLS interception. Accessibility-based detection is not universal. A second VpnService cannot coexist with v2rayNG. These are platform constraints, not bugs that can be solved by claiming full coverage.
