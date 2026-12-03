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
The initial source is the Bakht gambling-directory section. Source attribution and discovery time are retained. The source is not treated as authoritative; records begin as CANDIDATE and require independent validation before blocking.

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
