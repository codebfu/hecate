# File Commands

Hecate provides first-class file transfer commands. All three require operator approval when `requires_approval_for_shell` is enabled on the AI identity.

Path access uses the same allowlist as `shell.run`: `shell_policy.allowed_cwd` (prefix match, subdirectories allowed).

## Preferred: transfer URLs (bytes never enter the conversation)

If you can run shell commands locally (coding agents such as Claude Code or opencode), move file bytes with
`curl` against short-lived URLs instead of base64 tool arguments or results.

- URLs are **single use**, expire after about **10 minutes**, and are bound to your identity and to one artifact.
- Uploads are limited to your `max_file_bytes` (enforced while streaming). The server computes the sha256;
  if you passed `sha256` / `size_bytes` to `create_upload_url`, they are verified and a mismatch rejects the upload.
- Treat the URL as a secret: do not paste it into commands sent to remote machines or into files.
- On Windows PowerShell call `curl.exe` (plain `curl` may be an alias of `Invoke-WebRequest`).
- A failed transfer consumes the URL: request a new one.

### Upload (for file.push or desktop.clipboard.set)

1. `create_upload_url { "filename": "app.conf", "size_bytes": 1234 }` → `artifact_id`, `upload_url`, `curl`.
2. Run the returned line locally, replacing `<local_path>`:

   ```sh
   curl -fsS -T ./app.conf "https://hecate.example/api/v1/transfers/htx_…"
   ```

   It prints `{"artifact_id": "…", "sha256": "…", "size_bytes": 1234, …}`.
3. `execute_command` with `file.push` and `{ "dest_path", "artifact_id", "sha256" }` (see below).
   Approval rules are unchanged: `file.push` still goes through `execute_command` and its approval policy.

The artifact expires 24 hours after upload, like inline uploads.

### Download (file.pull, remote.download, screenshots, frames, clipboard images)

1. `download_command_artifact { "command_id": "…", "mode": "url" }` → `download_url`, `size_bytes`, `sha256`, `curl`.
2. Run `curl -fsS -o <local_path> "<download_url>"` locally and verify the sha256 if needed.

Full stdout/stderr of any finished command: `download_command_artifact { "command_id": "…", "source": "stdout", "mode": "url" }`.

### Inline fallback

`upload_command_artifact` (base64 argument) and `download_command_artifact` with the default `mode: "content"`
still work, but the bytes stay in the conversation. Use them only for small text files (≤ 64 KiB) or when no
local shell is available.

## file.pull

Read a file from the machine and stage it on the server for AI download.

```json
{
  "machine_id": "<uuid>",
  "command_name": "file.pull",
  "params": { "path": "/tmp/data/config.yml" }
}
```

After `get_command` returns `completed`, parse stdout JSON for `artifact_id`, then call `download_command_artifact`
(`mode: "url"` recommended).

## file.push

Two-step workflow:

1. **Upload** — `create_upload_url` + local `curl` (preferred), or `upload_command_artifact` with base64 content for small text files
2. **Enqueue** — `execute_command`:

```json
{
  "machine_id": "<uuid>",
  "command_name": "file.push",
  "params": {
    "dest_path": "/tmp/deploy/app.conf",
    "artifact_id": "<uuid from upload>",
    "sha256": "<sha256 from upload>",
    "mode": "0644"
  }
}
```

## remote.download

Download an HTTPS URL from the machine network.

```json
{
  "machine_id": "<uuid>",
  "command_name": "remote.download",
  "params": {
    "url": "https://example.com/pkg.tar.gz",
    "dest_path": "/tmp/pkg.tar.gz",
    "headers": { "Authorization": "Bearer token" }
  }
}
```

- `dest_path` is optional. When omitted, the downloaded bytes are staged as an output artifact (like `file.pull`).
- Only `https://` URLs are allowed. Private/reserved IP targets are blocked.

## Limits

- Max file size: see `max_file_bytes` in `hecate://context/permissions` (default 50 MiB).
- Artifacts expire after 24 hours on the server; transfer URLs after about 10 minutes or first use.

## Local file manipulation

Path access uses the same `allowed_cwd` allowlist. All commands require operator approval when `requires_approval_for_shell` is enabled.

| Command | Params |
|---------|--------|
| `file.copy` | `{ "src", "dest" }` |
| `file.move` | `{ "src", "dest" }` |
| `file.rename` | `{ "path", "new_name" }` |
| `file.delete` | `{ "path" }` |
| `folder.mkdir` | `{ "path", "mode"? }` — creates one directory level |
| `folder.rmdir` | `{ "path" }` — empty directory only |
| `folder.rename` | `{ "path", "new_name" }` |
| `folder.move` | `{ "src", "dest" }` |
| `folder.copy` | `{ "src", "dest" }` — recursive |

Destinations must not exist. `folder.rmdir` fails if the directory is not empty.

## Before calling

1. Read `hecate://context/permissions` — confirm command is allowed and paths fall under `allowed_cwd`.
2. Use async workflow: `execute_command` with `wait=false`, then poll `get_command`.
