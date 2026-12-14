# MCP client setup

Connect an MCP client to a remote Hecate MCP server over **Streamable HTTP** (HTTPS).

This guide covers **Cursor**, **Claude Code**, and **Hermes Agent**.

## Prerequisites (all clients)

- Hecate deployed and reachable at `https://<fqdn>:<port>/mcp`  
  Production default: `https://<fqdn>:18443/mcp`
- Prefer exposing MCP only on a private network or behind edge auth (mTLS / IP allowlist). Do not rely solely on Host-header allowlists when a reverse proxy rewrites `Host`.
- An **AI API key** for your AI identity (operator UI: **Admin → AI identities → API keys**)
  - Format: `hecate_<hex>` — shown once at creation; store it securely
  - This is **not** the server `INTERNAL_TOKEN` (that token is only used between MCP and the Rust API)
- JSON request bodies to `/mcp` are limited to **2 MiB**; move files with transfer URLs (`create_upload_url` / `download_command_artifact` `mode: "url"` + `curl`) instead of base64 tool arguments.

Replace placeholders below:

| Placeholder | Example |
|---|---|
| `<FQDN>` / URL | `https://hecate.example.com:18443/mcp` |
| API key | `hecate_…` (or `$HECATE_MCP_API_KEY`) |

## Authentication model

```text
Client  --Bearer AI API key-->  MCP  --X-Internal-Token-->  Rust API
```

- **Client → MCP**: `Authorization: Bearer <ai_api_key>` on every HTTP request
- **MCP → API**: `X-Internal-Token` (server-side only; never put this in a client config)
- Permissions and machine scope are enforced in the Rust API for the authenticated AI identity

## Verify the endpoint

Without a token, the server must return **401** (not a connection error):

```bash
curl -sS -X POST "https://hecate.example.com:18443/mcp" \
  -H "Content-Type: application/json" \
  -d '{}'
```

Expected:

```json
{"jsonrpc":"2.0","error":{"code":-32000,"message":"Unauthorized: Bearer API key required"},"id":null}
```

---

## Cursor

Config files:

- **Global**: `~/.cursor/mcp.json` (all projects)
- **Project**: `.cursor/mcp.json` in the repo root (team-shared; use env interpolation, never commit secrets)

### Recommended — environment variable

```json
{
  "mcpServers": {
    "hecate": {
      "url": "https://hecate.example.com:18443/mcp",
      "headers": {
        "Authorization": "Bearer ${env:HECATE_MCP_API_KEY}"
      }
    }
  }
}
```

```bash
export HECATE_MCP_API_KEY="hecate_your_api_key_here"
```

Restart Cursor after changing `mcp.json` or environment variables.

### Inline token (local testing only)

```json
{
  "mcpServers": {
    "hecate": {
      "url": "https://hecate.example.com:18443/mcp",
      "headers": {
        "Authorization": "Bearer hecate_your_api_key_here"
      }
    }
  }
}
```

Do not commit real API keys to git.

### Verify in Cursor

1. Open **Customize** in the sidebar → enable **hecate**
2. Open **Output** (`Ctrl+Shift+U`) → channel **MCP Logs**
3. Confirm initialization without auth or TLS errors
4. Ask the agent to call `list_machines` or read `hecate://skill/overview`

---

## Claude Code

Claude Code talks to remote MCP over HTTP (`type: "http"`; alias `streamable-http`). A JSON entry with `url` but **no** `type` is invalid and will be skipped.

### CLI (quickest)

```bash
claude mcp add --transport http hecate \
  https://hecate.example.com:18443/mcp \
  --header "Authorization: Bearer ${HECATE_MCP_API_KEY}"
```

Scopes: `--scope local` (default, this project), `--scope project` (`.mcp.json` in the repo), or `--scope user` (all projects).

### Project file — `.mcp.json`

```json
{
  "mcpServers": {
    "hecate": {
      "type": "http",
      "url": "https://hecate.example.com:18443/mcp",
      "headers": {
        "Authorization": "Bearer ${HECATE_MCP_API_KEY}"
      }
    }
  }
}
```

Claude Code expands `${HECATE_MCP_API_KEY}` from the environment. Prefer that over hard-coding the key in a committed `.mcp.json`.

### User / local scopes — `~/.claude.json`

Same server object under the top-level `mcpServers` key (user scope) or under the project entry (local scope). Always include `"type": "http"`.

### Verify in Claude Code

```bash
# In a Claude Code session:
/mcp
```

Confirm `hecate` shows as **connected**. Then ask for `list_machines` or resource `hecate://skill/overview`.

### Claude Desktop note

Claude Desktop historically uses stdio via `claude_desktop_config.json`. For a remote Hecate HTTP endpoint, prefer **Claude Code** (above) or Desktop **Custom Connectors** if your plan supports remote HTTP connectors. Do not paste a Cursor-style `url`-only block into Desktop’s stdio config without a supported remote-HTTP path.

---

## Hermes Agent

Configure under `mcp_servers` in `~/.hermes/config.yaml`. Hermes supports HTTP / Streamable HTTP with custom headers.

```yaml
mcp_servers:
  hecate:
    url: "https://hecate.example.com:18443/mcp"
    headers:
      Authorization: "Bearer hecate_your_api_key_here"
    timeout: 180
```

Prefer injecting the key from the environment if your Hermes version supports it; otherwise keep the token only in this local config file (mode `0600`) and never commit it.

After editing:

1. Run `/reload-mcp` in a chat session (or restart Hermes)
2. Run `/tools` or ask: “What MCP tools do you have available?”
3. Hermes names tools as `mcp__hecate__<toolname>` (for example `mcp__hecate__list_machines`)

Official Hermes MCP docs: [MCP integration](https://nousresearch-hermes-agent.mintlify.app/user-guide/features/mcp).

---

## Available capabilities

### Tools

| Tool | Purpose |
|------|---------|
| `list_machines` | Machines authorized for your AI identity |
| `get_machine` | Machine detail by UUID |
| `list_commands` | Command history / queue |
| `get_command` | Poll command status (async workflow) |
| `execute_command` | Enqueue a command on a machine (async by default) |
| `cancel_command` | Cancel a pending command |
| `create_upload_url` | Single-use upload URL + `curl -T` line for `file.push` / clipboard images |
| `download_command_artifact` | Command output file; `mode: "url"` returns a single-use download URL + `curl -o` line |

Other tools (permissions, queue, audit, authz, feature repository, …) appear once the client finishes MCP initialization. Read `hecate://skill/overview` first when onboarding a new agent session.

### Tool exposure: `full` vs `core`

Every request an LLM client sends carries the JSON schema of every listed tool. Clients that do not defer tools
(many coding agents, small local models) pay for all ~55 schemas (about 10k tokens) on each turn.

Set **AI Identities → MCP tools** (or `PATCH /api/v1/admin/ai-identities/{id}` with `{"tool_exposure": "core"}`) to:

| Mode | `tools/list` | Approx. size |
|---|---|---|
| `full` (default) | every tool | ~10k tokens |
| `core` | `list_machines`, `get_machine`, `execute_command`, `get_command`, `cancel_command`, `create_upload_url`, `download_command_artifact` + `search_tools`, `describe_tool`, `call_tool` | ~2k tokens |

In `core` mode the agent finds other tools with `search_tools`, reads one schema with `describe_tool`, and invokes it
with `call_tool` (same validation, authorization, approvals and audit as a direct call). Tools outside the identity's
effective rights are never returned. After `describe_tool` the tool is added to the session's `tools/list` and the
server sends `notifications/tools/list_changed` (disable with `MCP_REVEAL_DESCRIBED_TOOLS=0`). The mode is read when
the MCP session is initialized: reconnect the client after changing it.

### Moving files without filling the context

Agents with a local shell should never base64 files through tool calls:

1. `create_upload_url { "filename": "app.conf" }` → run the returned `curl -fsS -T <local_path> "<upload_url>"` locally
   → `execute_command` `file.push` with `{ dest_path, artifact_id, sha256 }`.
2. `download_command_artifact { "command_id": "…", "mode": "url" }` → run `curl -fsS -o <local_path> "<download_url>"`.

URLs are single use, expire after 10 minutes (`TRANSFER_URL_TTL_SECS` on the API), and are served by the API at
`/api/v1/transfers/{token}` on the same public origin as the UI (the default Caddy routing already forwards it).
Suggested instruction for an agent's `AGENTS.md`:

```markdown
When pushing a file to a Hecate machine, call `create_upload_url` and run the returned `curl` command with your shell,
then `execute_command` file.push. Never send file content as base64. Download outputs with
`download_command_artifact` `mode: "url"` + curl.
```

### Server settings (MCP container)

| Variable | Default | Effect |
|---|---|---|
| `MCP_TOOL_EXPOSURE` | `identity` | `identity` follows each identity's setting; `full` / `core` force a mode for every session |
| `MCP_REVEAL_DESCRIBED_TOOLS` | `1` | `describe_tool` adds the tool to the session's `tools/list` |
| `HECATE_TRANSFER_BASE_URL` | `HECATE_PUBLIC_BASE_URL` | Public origin used to build transfer URLs, when the API is not reachable on the public base URL |

### Resources

Static skills and rules (`hecate://skill/*`, `hecate://rule/*`) plus live permissions at `hecate://context/permissions`.

---

## Troubleshooting

| Symptom | Likely cause |
|---------|----------------|
| Connection refused / timeout | Firewall, wrong host/port, or stack not running |
| TLS / certificate error | Wrong cert on host (see [install.md](install.md) / Ansible TLS notes) |
| `401 Unauthorized` | Missing or invalid AI API key; revoked key |
| `403 Forbidden: invalid Host header` | Public FQDN missing from derived/`MCP_ALLOWED_HOSTS` allowlist; set `HECATE_PUBLIC_BASE_URL` or override `MCP_ALLOWED_HOSTS` |
| `503 missing internal token` | Server misconfiguration (`HECATE_INTERNAL_TOKEN` unset) |
| `invalid or missing session` / Streamable HTTP error on reconnect | Client retried `initialize` with a stale `mcp-session-id` (fixed in MCP ≥ 1.1.8: stale init is accepted; unknown non-init sessions return HTTP 404) |
| `404 Session not found` | Expected after MCP restart; client must re-initialize (most clients do this automatically) |
| Claude: server skipped / `url` without `type` | Add `"type": "http"` to the Claude Code entry |
| Cursor: tools empty / server disabled | Enable the server in **Customize**; check MCP Logs |
| Hermes: tools missing after edit | Run `/reload-mcp` |
| `core` mode not applied / still every tool | Mode is read at MCP `initialize`: reconnect the client; check `MCP_TOOL_EXPOSURE` is not forcing `full` |
| `Transfer URLs are unavailable` | Set `HECATE_PUBLIC_BASE_URL` (or `HECATE_TRANSFER_BASE_URL`) on the MCP container |
| `curl: (22) … 404` on a transfer URL | URL already used, expired (10 min), or identity disabled: request a new one |
| `curl: (22) … 413` on upload | File larger than `max_file_bytes` (or than the declared `size_bytes`) |

---

## Local development

Run MCP against a local API (stdio is not required; HTTP is fine):

```bash
cd packages/mcp
export HECATE_API_URL=http://127.0.0.1:8080
export HECATE_INTERNAL_TOKEN=dev-internal-token
export MCP_PORT=3100
export MCP_ALLOWED_HOSTS=127.0.0.1,localhost
npm run dev
```

Point any client at `http://127.0.0.1:3100/mcp` with the same `Authorization: Bearer …` header pattern as above.
