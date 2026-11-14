# GODEYE

Privacy-conscious website analytics for **GODHAND** and **Missangel**, managed from one dashboard.

> GODEYE is an observability and analytics tool, not an exploitation tool. It does not break into devices, bypass authentication, reveal a visitor's identity, or capture passwords, form contents, or private messages.

## MVP architecture

- Cloudflare Worker: receives and validates minimal analytics events.
- Cloudflare D1: stores event records.
- Separate site identifiers: `godhand` and `missangel`.
- One dashboard foundation (to be added in the next phase).
- GitHub Actions deployment will be configured after local configuration and secrets are reviewed.

## Privacy and security defaults

- No raw IP storage.
- No device fingerprinting.
- No keystroke, form-value, password, clipboard, camera, or microphone collection.
- No covert session recording.
- Collect only page views and coarse scroll-depth events.
- Use a short-lived random session identifier, rotated daily.
- Configure allowed website origins before accepting production traffic.
- Provide clear notice and obtain consent where required by law.

## Repository layout

- `src/worker.js` — ingestion API
- `public/tracker.js` — lightweight browser tracker
- `schema/schema.sql` — D1 schema
- `wrangler.toml` — Cloudflare Worker configuration

## Setup

1. Create a D1 database named `godeye-db`.
2. Put its database ID in `wrangler.toml`.
3. Configure `ALLOWED_ORIGINS` as a comma-separated list of the exact origins you control.
4. Deploy only after reviewing the configuration and testing in a non-production environment.
5. Add the tracker to each site with its own site ID.

No existing GODHAND or Missangel files are changed by this repository.

## Status

Foundation only. No production deployment has been performed.
