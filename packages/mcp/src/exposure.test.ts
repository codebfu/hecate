// Copyright (C) 2026 Gaultier HUBERT
// SPDX-License-Identifier: GPL-3.0-or-later

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ToolListChangedNotificationSchema } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it, vi } from "vitest";
import { HecateApiClient } from "./client.js";
import { createMcpServer, resolveToolExposure } from "./index.js";
import { isToolAllowed, oneLine, rankTools } from "./tools/exposure.js";
import { presentCommandDetail, utf8Tail } from "./tools/get_command.js";
import { compactMachineListing } from "./tools/list_machines.js";
import { CORE_TOOL_NAMES, META_TOOL_NAMES, TOOL_SPECS } from "./tools/specs.js";
import type { ToolExposure } from "./types.js";

const MACHINE_ID = "00000000-0000-4000-8000-0000000000aa";
const COMMAND_ID = "00000000-0000-4000-8000-0000000000bb";
const ARTIFACT_ID = "00000000-0000-4000-8000-0000000000cc";
const TOKEN = `htx_${"A".repeat(43)}`;

interface Rights {
  allowed_commands: string[];
  allowed_admin_commands: string[];
}

type FetchCall = { method: string; path: string; body: unknown };

/** Fake Rust internal API: records calls and answers the routes the tools use. */
function fakeApi(rights: Rights) {
  const calls: FetchCall[] = [];
  const fetchImpl = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    const method = init?.method ?? "GET";
    let body: unknown;
    if (typeof init?.body === "string") {
      body = JSON.parse(init.body);
    }
    calls.push({ method, path: url.pathname, body });

    switch (`${method} ${url.pathname}`) {
      case "GET /internal/effective-rights":
        return Response.json({
          summary: {},
          assignments: [],
          machine_ids: [],
          machine_tags: [],
          ...rights,
        });
      case "POST /internal/admin-commands":
        return Response.json({ command_name: (body as { command_name: string }).command_name, result: { ok: true } });
      case "GET /internal/machines":
        return Response.json({
          machines: [
            {
              id: MACHINE_ID,
              hostname: "web-01",
              os: "linux",
              arch: "x86_64",
              tags: ["os:linux", "env:prod"],
              status: "online",
              agent_version: "1.3.0",
              agent_runtime: { elevation: "sudo" },
            },
          ],
        });
      case "POST /internal/transfers/upload":
        return Response.json(
          {
            artifact_id: ARTIFACT_ID,
            upload_path: `/api/v1/transfers/${TOKEN}`,
            expires_at: "2026-12-14T12:10:00Z",
            max_bytes: 1024,
            filename: "app.conf",
            method: "PUT",
          },
          { status: 201 },
        );
      case "POST /internal/transfers/download":
        return Response.json(
          {
            command_id: COMMAND_ID,
            source: (body as { source: string }).source,
            download_path: `/api/v1/transfers/${TOKEN}`,
            expires_at: "2026-12-14T12:10:00Z",
            size_bytes: 42,
            sha256: "b".repeat(64),
            filename: "report.pdf",
          },
          { status: 201 },
        );
      default:
        if (method === "GET" && url.pathname === `/internal/commands/${COMMAND_ID}/artifact`) {
          return new Response(Buffer.from("legacy-bytes"), {
            headers: { "x-sha256": "c".repeat(64) },
          });
        }
        return Response.json({ message: `unexpected ${method} ${url.pathname}` }, { status: 500 });
    }
  });
  const client = new HecateApiClient({
    baseUrl: "http://api.test",
    internalToken: "internal",
    apiKey: "hecate_test",
    fetchImpl: fetchImpl as unknown as typeof fetch,
  });
  return { client, calls };
}

async function connect(toolExposure: ToolExposure, rights: Rights, revealDescribedTools = true) {
  const api = fakeApi(rights);
  const server = createMcpServer(api.client, {
    publicBaseUrl: "https://hecate.example",
    toolExposure,
    revealDescribedTools,
  });
  const client = new Client({ name: "vitest", version: "0.0.1" });
  const listChanged = vi.fn();
  client.setNotificationHandler(ToolListChangedNotificationSchema, listChanged);
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  return { client, server, listChanged, calls: api.calls };
}

function textOf(result: unknown): string {
  const content = (result as { content?: Array<{ text?: string }> }).content ?? [];
  return content.map((entry) => entry.text ?? "").join("\n");
}

function jsonOf(result: unknown): Record<string, unknown> {
  return JSON.parse(textOf(result)) as Record<string, unknown>;
}

const NO_RIGHTS: Rights = { allowed_commands: [], allowed_admin_commands: [] };
const OPERATOR_RIGHTS: Rights = {
  allowed_commands: ["shell.run", "file.push", "file.pull", "permissions.request"],
  allowed_admin_commands: ["admin.audit.list", "admin.queue.list"],
};

describe("tool exposure: tools/list", () => {
  it("full mode lists every tool except the meta-tools", async () => {
    const { client } = await connect("full", NO_RIGHTS);
    const { tools } = await client.listTools();
    const names = tools.map((tool) => tool.name).sort();
    const expected = TOOL_SPECS.map((spec) => spec.name)
      .filter((name) => !(META_TOOL_NAMES as readonly string[]).includes(name))
      .sort();
    expect(names).toEqual(expected);
  });

  it("core mode lists only core tools and the three meta-tools", async () => {
    const { client } = await connect("core", OPERATOR_RIGHTS);
    const { tools } = await client.listTools();
    expect(tools.map((tool) => tool.name).sort()).toEqual(
      [...CORE_TOOL_NAMES, ...META_TOOL_NAMES].sort(),
    );
  });

  it("core mode refuses direct calls to hidden tools", async () => {
    const { client, calls } = await connect("core", OPERATOR_RIGHTS);
    const result = await client.callTool({ name: "list_audit_events", arguments: {} });
    expect(result.isError).toBe(true);
    expect(textOf(result)).toContain("disabled");
    expect(calls.some((call) => call.path === "/internal/admin-commands")).toBe(false);
  });
});

describe("tool exposure: search_tools", () => {
  it("returns names and one-line descriptions of hidden tools the identity may call", async () => {
    const { client } = await connect("core", OPERATOR_RIGHTS);
    const result = jsonOf(await client.callTool({ name: "search_tools", arguments: { query: "audit" } }));
    const tools = result.tools as Array<{ name: string; description: string }>;
    expect(tools[0]?.name).toBe("list_audit_events");
    expect(Object.keys(tools[0]!).sort()).toEqual(["description", "name"]);
    expect(JSON.stringify(result)).not.toContain("inputSchema");
  });

  it("filters out tools outside effective rights", async () => {
    const { client } = await connect("core", OPERATOR_RIGHTS);
    const result = jsonOf(await client.callTool({ name: "search_tools", arguments: { query: "", limit: 60 } }));
    const names = (result.tools as Array<{ name: string }>).map((tool) => tool.name);
    expect(names).toContain("list_audit_events");
    expect(names).toContain("list_action_queue");
    expect(names).toContain("request_permissions");
    expect(names).toContain("upload_command_artifact");
    expect(names).toContain("list_commands");
    expect(names).not.toContain("create_fleet_scope");
    expect(names).not.toContain("approve_queue_command");
    expect(names).not.toContain("list_my_permission_requests");
    expect(names).not.toContain("search_tools");
    // Visible core tools are not "hidden" and are not repeated.
    expect(names).not.toContain("execute_command");
  });

  it("returns nothing an identity without rights could call", async () => {
    const { client } = await connect("core", NO_RIGHTS);
    const result = jsonOf(await client.callTool({ name: "search_tools", arguments: { query: "fleet scope" } }));
    expect(result.tools).toEqual([]);
  });
});

describe("tool exposure: describe_tool", () => {
  it("returns the schema and reveals the tool with tools/list_changed", async () => {
    const { client, listChanged } = await connect("core", OPERATOR_RIGHTS);
    const described = jsonOf(
      await client.callTool({ name: "describe_tool", arguments: { name: "list_action_queue" } }),
    );
    expect(described.name).toBe("list_action_queue");
    expect(described.directly_callable).toBe(true);
    expect(JSON.stringify(described.input_schema)).toContain("include_recent");

    await vi.waitFor(() => expect(listChanged).toHaveBeenCalled());
    const { tools } = await client.listTools();
    expect(tools.map((tool) => tool.name)).toContain("list_action_queue");
    const direct = await client.callTool({ name: "list_action_queue", arguments: {} });
    expect(direct.isError).toBeFalsy();
  });

  it("does not reveal when disabled by configuration", async () => {
    const { client, listChanged } = await connect("core", OPERATOR_RIGHTS, false);
    const described = jsonOf(
      await client.callTool({ name: "describe_tool", arguments: { name: "list_action_queue" } }),
    );
    expect(described.directly_callable).toBe(false);
    expect(listChanged).not.toHaveBeenCalled();
    const { tools } = await client.listTools();
    expect(tools.map((tool) => tool.name)).not.toContain("list_action_queue");
  });

  it("refuses tools outside effective rights", async () => {
    const { client } = await connect("core", OPERATOR_RIGHTS);
    const result = await client.callTool({ name: "describe_tool", arguments: { name: "create_fleet_scope" } });
    expect(result.isError).toBe(true);
    expect(textOf(result)).toContain("not permitted");
  });
});

describe("tool exposure: call_tool", () => {
  it("enforces authz before reaching the API", async () => {
    const { client, calls } = await connect("core", OPERATOR_RIGHTS);
    const result = await client.callTool({
      name: "call_tool",
      arguments: { name: "approve_queue_command", arguments: { command_id: COMMAND_ID } },
    });
    expect(result.isError).toBe(true);
    expect(textOf(result)).toContain("not permitted");
    expect(calls.some((call) => call.path === "/internal/admin-commands")).toBe(false);
  });

  it("invokes the same handler and API request as a direct call", async () => {
    const core = await connect("core", OPERATOR_RIGHTS);
    const viaMeta = await core.client.callTool({
      name: "call_tool",
      arguments: { name: "list_audit_events", arguments: { limit: 5 } },
    });
    const full = await connect("full", OPERATOR_RIGHTS);
    const direct = await full.client.callTool({ name: "list_audit_events", arguments: { limit: 5 } });

    expect(viaMeta.isError).toBeFalsy();
    expect(textOf(viaMeta)).toBe(textOf(direct));
    const metaCall = core.calls.find((call) => call.path === "/internal/admin-commands");
    const directCall = full.calls.find((call) => call.path === "/internal/admin-commands");
    expect(metaCall?.body).toEqual({ command_name: "admin.audit.list", params: { limit: 5 } });
    expect(metaCall?.body).toEqual(directCall?.body);
  });

  it("validates arguments against the target schema", async () => {
    const { client, calls } = await connect("core", OPERATOR_RIGHTS);
    const result = await client.callTool({
      name: "call_tool",
      arguments: { name: "list_audit_events", arguments: { limit: 1000 } },
    });
    expect(result.isError).toBe(true);
    expect(textOf(result)).toContain("Invalid arguments for tool list_audit_events");
    expect(calls.some((call) => call.path === "/internal/admin-commands")).toBe(false);
  });

  it("refuses to call meta-tools and unknown tools", async () => {
    const { client } = await connect("core", OPERATOR_RIGHTS);
    for (const name of ["call_tool", "search_tools", "rm_rf"]) {
      const result = await client.callTool({ name: "call_tool", arguments: { name, arguments: {} } });
      expect(result.isError, name).toBe(true);
    }
  });
});

describe("file transfer tools", () => {
  it("create_upload_url returns an absolute single-use URL and a curl line", async () => {
    const { client, calls } = await connect("core", OPERATOR_RIGHTS);
    const result = jsonOf(
      await client.callTool({
        name: "create_upload_url",
        arguments: { filename: "app.conf", size_bytes: 12, sha256: "A".repeat(64) },
      }),
    );
    expect(result.artifact_id).toBe(ARTIFACT_ID);
    expect(result.upload_url).toBe(`https://hecate.example/api/v1/transfers/${TOKEN}`);
    expect(result.curl).toBe(`curl -fsS -T <local_path> "https://hecate.example/api/v1/transfers/${TOKEN}"`);
    expect(calls.find((call) => call.path === "/internal/transfers/upload")?.body).toEqual({
      filename: "app.conf",
      size_bytes: 12,
      sha256: "a".repeat(64),
    });
  });

  it("download_command_artifact mode=url returns a download URL, size and sha256", async () => {
    const { client } = await connect("full", OPERATOR_RIGHTS);
    const result = jsonOf(
      await client.callTool({
        name: "download_command_artifact",
        arguments: { command_id: COMMAND_ID, mode: "url", source: "stdout" },
      }),
    );
    expect(result).toMatchObject({
      command_id: COMMAND_ID,
      source: "stdout",
      size_bytes: 42,
      sha256: "b".repeat(64),
      curl: `curl -fsS -o <local_path> "https://hecate.example/api/v1/transfers/${TOKEN}"`,
    });
    expect(JSON.stringify(result)).not.toContain("report.pdf");
  });

  it("download_command_artifact keeps the legacy base64 content mode by default", async () => {
    const { client } = await connect("full", OPERATOR_RIGHTS);
    const result = await client.callTool({
      name: "download_command_artifact",
      arguments: { command_id: COMMAND_ID },
    });
    expect(textOf(result)).toContain(Buffer.from("legacy-bytes").toString("base64"));
    expect(textOf(result)).toContain("BEGIN UNTRUSTED OUTPUT");
  });

  it("rejects stdout/stderr in content mode", async () => {
    const { client } = await connect("full", OPERATOR_RIGHTS);
    const result = await client.callTool({
      name: "download_command_artifact",
      arguments: { command_id: COMMAND_ID, source: "stderr" },
    });
    expect(result.isError).toBe(true);
  });
});

describe("compact results", () => {
  it("list_machines defaults to the compact view", async () => {
    const { client } = await connect("full", OPERATOR_RIGHTS);
    const compact = textOf(await client.callTool({ name: "list_machines", arguments: {} }));
    expect(compact).toContain('"online": true');
    expect(compact).toContain('"name": "web-01"');
    expect(compact).not.toContain("agent_runtime");
    const full = textOf(await client.callTool({ name: "list_machines", arguments: { view: "full" } }));
    expect(full).toContain("agent_runtime");
  });

  it("keeps the hostname under untrusted output in compact view", () => {
    const { metadata, untrusted } = compactMachineListing([
      { id: "m1", hostname: "evil-host", os: "linux", arch: "x86_64", tags: ["a"], status: "offline" },
    ]);
    expect(JSON.stringify(metadata)).not.toContain("evil-host");
    expect(metadata.machines[0]).toEqual({ id: "m1", os: "linux", online: false, tags: ["a"] });
    expect(untrusted.machines[0]).toEqual({ id: "m1", name: "evil-host" });
  });

  it("get_command output is untouched without max_output_bytes", () => {
    const detail = {
      command_id: COMMAND_ID,
      machine_id: MACHINE_ID,
      command_name: "shell.run",
      status: "completed" as const,
      result: { command_id: COMMAND_ID, stdout: "x".repeat(100_000), stderr: "", truncated: false },
    };
    const { metadata, untrustedOutput } = presentCommandDetail(detail);
    expect(untrustedOutput?.stdout).toHaveLength(100_000);
    expect(metadata).not.toHaveProperty("output");
  });

  it("get_command keeps the tail and reports truncation with max_output_bytes", () => {
    const stdout = `${"a".repeat(5000)}END`;
    const detail = {
      command_id: COMMAND_ID,
      machine_id: MACHINE_ID,
      command_name: "shell.run",
      status: "completed" as const,
      result: { command_id: COMMAND_ID, stdout, stderr: "warn", truncated: false },
    };
    const { metadata, untrustedOutput } = presentCommandDetail(detail, 1024);
    expect(untrustedOutput?.stdout).toHaveLength(1024);
    expect(untrustedOutput?.stdout?.endsWith("END")).toBe(true);
    expect(untrustedOutput?.stderr).toBe("warn");
    expect(metadata.output).toMatchObject({
      truncated: true,
      stdout_total_bytes: 5003,
      stderr_total_bytes: 4,
      max_output_bytes: 1024,
    });
    expect(String((metadata.output as { full_output: string }).full_output)).toContain('mode: "url"');
  });

  it("utf8Tail never splits a multi-byte character", () => {
    const tail = utf8Tail("ééééé", 3); // each é is 2 bytes
    expect(tail.text).toBe("é");
    expect(tail.totalBytes).toBe(10);
  });
});

describe("exposure helpers", () => {
  it("mirrors API allowlist checks including wildcards", () => {
    const rights = { allowedCommands: ["file.push"], allowedAdminCommands: ["*"] };
    expect(isToolAllowed({ kind: "identity" }, rights)).toBe(true);
    expect(isToolAllowed({ kind: "commands" }, rights)).toBe(true);
    expect(isToolAllowed({ kind: "commands", anyOf: ["file.pull"] }, rights)).toBe(false);
    expect(isToolAllowed({ kind: "admin", command: "admin.repo.install" }, rights)).toBe(true);
    expect(isToolAllowed({ kind: "platform", command: "permissions.request" }, rights)).toBe(false);
    expect(isToolAllowed(undefined, rights)).toBe(false);
    expect(isToolAllowed({ kind: "commands" }, { allowedCommands: [], allowedAdminCommands: [] })).toBe(false);
  });

  it("ranks name matches above description matches", () => {
    const ranked = rankTools(
      [
        { name: "list_audit_events", description: "List audit log events." },
        { name: "list_action_queue", description: "Queue entries, see audit." },
        { name: "refresh_repo", description: "Refresh catalogue." },
      ],
      "audit events",
    );
    expect(ranked.map((tool) => tool.name)).toEqual(["list_audit_events", "list_action_queue"]);
  });

  it("keeps one sentence for summaries", () => {
    expect(oneLine("First sentence. Second sentence.")).toBe("First sentence.");
    expect(oneLine("x".repeat(500))).toHaveLength(160);
  });

  it("resolves the session mode from the identity, forced setting, or falls back to full", async () => {
    const core = { getAiContext: vi.fn(async () => ({ identity: { tool_exposure: "core" } })) };
    const legacy = { getAiContext: vi.fn(async () => ({ identity: {} })) };
    const failing = { getAiContext: vi.fn(async () => Promise.reject(new Error("401"))) };
    expect(await resolveToolExposure("identity", core as never)).toBe("core");
    expect(await resolveToolExposure(undefined, legacy as never)).toBe("full");
    expect(await resolveToolExposure("identity", failing as never)).toBe("full");
    expect(await resolveToolExposure("core", failing as never)).toBe("core");
    expect(await resolveToolExposure("full", core as never)).toBe("full");
    expect(core.getAiContext).toHaveBeenCalledOnce();
  });
});
