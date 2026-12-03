# AMORYG GUARDIAN AI

Android anti-gambling protection app. Private development repository.

## Project status
Early scaffold — not a functioning blocker yet.

## Principles
- Android app in Kotlin; no root required.
- Modular detection, policy, protection, storage, and UI layers.
- Conservative decisions: block confirmed gambling domains; quarantine uncertain matches for review.
- Privacy-first: no browsing-content upload by default.
- Must coexist with the user's existing VPN where technically possible. Android permits only one active VPN service per user/profile, so a second local VPN cannot run alongside v2rayNG.

## Build
GitHub Actions builds a debug APK on pushes and pull requests. Download it from the workflow run's Artifacts section.

## Planned modules
- `core/model`: domain verdicts and risk scores
- `core/detection`: domain rules and reputation checks
- `core/policy`: allow/block/quarantine decisions
- `data`: Room database and rule updates
- `protection`: integration points for supported Android protection methods
- `app`: UI and settings

## Safety note
This app is intended to help the device owner avoid gambling services. It does not guarantee detection of every site or payment flow. HTTPS page contents cannot be inspected by a normal app without explicit browser integration or risky TLS interception.
