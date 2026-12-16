# Changelog

## 1.5.0 — 2026-12-16

Passkey management from the operator profile.

### Added

- Profile & Security page lists the operator's passkeys (FIDO2 / WebAuthn) with name, creation date and last use, and lets the operator add or remove them.
- `GET /api/v1/auth/webauthn/credentials` and `DELETE /api/v1/auth/webauthn/credentials/{id}`. Removal revokes the credential (`revoked_at`); the last active passkey cannot be removed (checked under a row lock).
- Audit events `auth.webauthn.register` and `auth.webauthn.revoke`.

### Security

- After onboarding, registering a passkey now requires a session upgraded by passkey authentication (`auth_stage = full`). A password-only session could previously enrol its own passkey, so a stolen password was enough to bypass the second factor.

### Fixed

- Passkey names longer than 128 characters return HTTP 400 instead of a database error.

## 1.4.0 — 2026-12-14

Context-efficient MCP for LLM clients (MCP server 1.2.0).

### Added

- Per-identity `tool_exposure` (`full` | `core`, default `full`), set in AI Identities or with `PATCH /api/v1/admin/ai-identities/{id}`. In `core` mode `tools/list` returns only the core tools plus `search_tools`, `describe_tool` and `call_tool`; hidden tools are found and invoked lazily, filtered by effective rights, with the same validation, authz and audit as a direct call. `describe_tool` can reveal a tool for the session through `notifications/tools/list_changed`. A `core` session lists about 2k tokens of tools instead of about 10k.
- Single-use transfer URLs so file bytes never go through the model context: `create_upload_url` (then `curl -T` from the client shell) and `download_command_artifact` with `mode: "url"` (then `curl -o`). Tokens carry 256 random bits, are stored hashed, expire after 10 minutes (`TRANSFER_URL_TTL_SECS`), are bound to one identity and one artifact, and are never logged. Uploads are size-limited while streaming and the sha256 is computed server-side and checked against the optional client value. Served by the API at `/api/v1/transfers/{token}`.
- `get_command` and `execute_command` (with `wait=true`) accept `max_output_bytes` to keep only the tail of stdout and stderr, reported as `output.truncated` with total sizes. The full output is available through `download_command_artifact` with `source: "stdout" | "stderr"` and `mode: "url"`.
- `hecate://skill/execute-command` resource with the per-command notes previously embedded in the `execute_command` description.
- MCP settings: `MCP_TOOL_EXPOSURE` (`identity` | `full` | `core`), `MCP_REVEAL_DESCRIBED_TOOLS`, `HECATE_TRANSFER_BASE_URL`.

### Changed

- `list_machines` returns a compact view by default (id, name, os, online, tags); use `view: "full"` for the previous output.
- Shorter tool descriptions that point to `hecate://skill/*`; `hecate://skill/overview` and `hecate://skill/file-commands` document core mode and the URL transfer flow.
- `upload_command_artifact` (inline base64) and `download_command_artifact` content mode still work but are documented for small text files only.

### Fixed

- MCP Streamable HTTP: an `initialize` request carrying a stale `mcp-session-id` (after an MCP restart or a client reconnect) now opens a new session; other requests on an unknown session return HTTP 404 so clients re-initialize.
- `file.push` / `desktop.clipboard.set`: a rejected input artifact (unknown, expired, already used, sha256 mismatch) no longer leaves an orphan command in the queue; the queue insert and the artifact link now commit in one transaction. Expired artifacts can no longer be linked before the cleanup loop removes them.
- `remote.download` SSRF policy: the IPv6 check `fe80` used an impossible bit mask and never matched. Link-local stays covered by `is_unicast_link_local`; deprecated site-local `fec0::/10` is now blocked as well.
- E2E test `bootstrap_admin_flow` used a login longer than the 32-character limit.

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
