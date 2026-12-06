# Changelog

## 1.3.1 — 2026-12-07

### Fixed

- Enrollment QR code was blank: it was rendered as a `data:` image, which the server CSP (`default-src 'self'`) blocks. It is now drawn as inline SVG.

## 1.3.0 — 2026-12-06

### Added

- Android lampad support: `apk` installer type, `android` feature resolved as the agent component of `os:android` machines, reserved `android:*` tag namespace, path policy on `android.app.install`, and an enrollment QR code (`hecate-lampad://enroll`) in Machines → Enrollment.
- Enrollment endpoint selector: enrollment commands and the QR code can target the Hecate server or an active Propylaea proxy. Proxies report their agent-facing URL (`PUBLIC_URL`) at enrollment and in heartbeats; administrators can override it in Proxies (`PATCH /api/v1/admin/proxies/{id}/public-url`).

## 1.2.2 — 2026-11-08

### Fixed

- Cancelling a dispatched/running command now signals the agent via heartbeat so in-flight `shell.run` processes are killed instead of leaving the agent stuck until timeout.

### Added

- `GET /healthz` liveness endpoint; Docker/Caddy healthchecks and autoheal labels for production compose.
- Identity `cancel_command` may abort queued, dispatched, or running commands owned by that identity.

## 1.2.0 — 2026-09-30

### Added

- Propylaea rate-limit snapshots on proxy heartbeat (enroll / allowed / unrecognized).
- Admin API and proxy detail UI to list limited client IPs and queue unbans delivered on proxy sync.

## 1.0.0 — 2026-08-31

Initial public release.
