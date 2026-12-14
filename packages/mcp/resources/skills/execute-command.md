# execute_command reference

Per-command notes for `execute_command`. Always enqueue asynchronously (`wait=false`) and poll `get_command`;
see `hecate://skill/async-workflow`. Permissions and limits: `hecate://context/permissions`.

## shell.run

Params: `argv` (explicit array, no shell metacharacters), optional `cwd`, `env`, `timeout_secs`, `elevated`. See `hecate://skill/shell-run-usage` and `hecate://rule/shell-run`.


- Runs as the agent service user unless elevated=true (requires elevation_policy.enabled).
- elevated=true uses OS-specific elevation: sudo on Linux/macOS, admin service token on Windows.
- Never pass sudo, pkexec, or runas in argv; use the elevated flag instead.
- elevated=true always requires operator approval by default; set requires_approval_for_elevated=false on the identity to auto-approve.
- Read hecate://context/permissions, hecate://skill/authz-model, and hecate://skill/elevated-execution before privileged work.

## system.reboot

- Reboots the OS; completes only after the agent goes offline then online again (up to ~15 minutes).
- Requires elevation_policy.enabled and operator approval by default.
- Always poll get_command asynchronously — do not use wait=true (MCP wait max is 300s).
- See hecate://skill/system-reboot.

## Large output

Pass `max_output_bytes` to `get_command` (or to `execute_command` with `wait=true`) to keep only the last N bytes of stdout/stderr.
When truncated, the result metadata contains `output.truncated: true` and the total sizes; fetch the full output with
`download_command_artifact { command_id, source: "stdout" | "stderr", mode: "url" }` and a local `curl`.

## file.push

- Stage the file with `create_upload_url` + local `curl` (preferred) or `upload_command_artifact` (small text files only), then enqueue with `artifact_id` and `sha256`.
- See hecate://skill/file-commands for file.pull, file.push, remote.download, and local file/folder manipulation workflows.

## desktop.* (computer-use)

- Requires hecate-lampad-desktop helper in the user GUI session (tag gui:ready).
- See hecate://skill/desktop-commands for screenshot, input, clipboard, windows, app.launch, desktop.shell.run, multi-monitor, and session workflows.
- desktop.screenshot / desktop.session.frame / clipboard image: download via `download_command_artifact` (`mode: "url"` keeps bytes out of the conversation).

## Android machines (os:android, Hecate Lampad APK)

- desktop.* works without a helper: the app's accessibility service captures the screen and injects touch (click = tap, right click = long-press, drag = swipe, scroll = swipe). gui:ready requires that service to be enabled on the device.
- android.* adds: android.status, android.key (back/home/recents/notifications/...), android.screen.wake, android.ui.dump (accessibility tree with texts/ids/bounds — prefer it over screenshots to locate elements), android.ui.click (by text/resource_id/content_desc), android.app.list/install/uninstall/stop, android.intent.start.
- shell.run runs as the app user; elevated=true and android.app.stop/system.reboot need the android:root or android:shizuku tag (or android:device-owner for reboot and silent installs).
- desktop.clipboard.get is usually denied by Android in the background.

## helper.install

- Requires an enrolled, active agent. Installs one missing helper package (desktop or proxmox) that is already synced for the machine OS/arch.
- Params: { "component": "desktop" | "proxmox" }. Check get_machine.installable_helpers first.
- High-risk: operator approval may be required (same gate as agent.update).
- Poll get_command; do not treat this as an agent self-update.

## proxmox.*

- Prefer shell.run with qm/pvesh or an agent inside the VM; console use is for display, boot, installation, and recovery.
- Requires hecate-lampad-proxmox, the proxmox:console tag, and explicit proxmox.* permissions.
- Read hecate://rule/proxmox-console and hecate://skill/proxmox-console before use.
- proxmox.console.frame images are downloaded via `download_command_artifact` (`mode: "url"` recommended).
