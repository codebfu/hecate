// Copyright (C) 2026 Gaultier HUBERT
// SPDX-License-Identifier: GPL-3.0-or-later

import { afterEach, describe, expect, it, vi } from "vitest";
import type { Server } from "node:http";
import { createApp, type ServerConfig } from "./index.js";

vi.mock("./client.js", () => {
  class HecateApiClient {
    constructor(_opts: unknown) {}
  }
  return { HecateApiClient };
});

vi.mock("./tools/index.js", () => ({
  registerTools: () => undefined,
}));

vi.mock("./resources/index.js", () => ({
  registerResources: () => undefined,
}));

const config: ServerConfig = {
  port: 0,
  host: "127.0.0.1",
  apiBaseUrl: "http://127.0.0.1:8080",
  internalToken: "test-internal",
  allowedHosts: ["127.0.0.1", "localhost"],
  publicBaseUrl: "http://127.0.0.1",
};

function listen(app: ReturnType<typeof createApp>): Promise<{ server: Server; port: number }> {
  return new Promise((resolve, reject) => {
    const server = app.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (!address || typeof address === "string") {
        reject(new Error("expected TCP address"));
        return;
      }
      resolve({ server, port: address.port });
    });
  });
}

async function postJson(
  port: number,
  body: unknown,
  headers: Record<string, string> = {},
): Promise<{ status: number; json: unknown; sessionId: string | null }> {
  const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      authorization: "Bearer hecate_test_key",
      ...headers,
    },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  let json: unknown = text;
  try {
    json = JSON.parse(text);
  } catch {
    // SSE initialize responses are event-stream; keep raw text for status checks.
  }
  return {
    status: res.status,
    json,
    sessionId: res.headers.get("mcp-session-id"),
  };
}

const initializeBody = {
  jsonrpc: "2.0",
  id: 1,
  method: "initialize",
  params: {
    protocolVersion: "2024-11-05",
    capabilities: {},
    clientInfo: { name: "vitest", version: "0.0.1" },
  },
};

describe("streamable HTTP session recovery", () => {
  let server: Server | undefined;

  afterEach(async () => {
    if (!server) {
      return;
    }
    await new Promise<void>((resolve, reject) => {
      server!.close((err) => (err ? reject(err) : resolve()));
    });
    server = undefined;
  });

  it("accepts initialize with a stale mcp-session-id and returns a new session", async () => {
    const app = createApp(config);
    const listening = await listen(app);
    server = listening.server;

    const first = await postJson(listening.port, initializeBody, {
      "mcp-session-id": "00000000-0000-4000-8000-000000000099",
    });
    expect(first.status).toBe(200);
    expect(first.sessionId).toBeTruthy();
    expect(first.sessionId).not.toBe("00000000-0000-4000-8000-000000000099");
  });

  it("returns 404 for unknown session on non-initialize POST", async () => {
    const app = createApp(config);
    const listening = await listen(app);
    server = listening.server;

    const res = await postJson(
      listening.port,
      { jsonrpc: "2.0", id: 2, method: "tools/list" },
      { "mcp-session-id": "00000000-0000-4000-8000-000000000099" },
    );
    expect(res.status).toBe(404);
    expect(res.json).toEqual({
      jsonrpc: "2.0",
      error: { code: -32001, message: "Session not found" },
      id: null,
    });
  });

  it("returns 400 when session id is missing on non-initialize POST", async () => {
    const app = createApp(config);
    const listening = await listen(app);
    server = listening.server;

    const res = await postJson(listening.port, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/list",
    });
    expect(res.status).toBe(400);
    expect(res.json).toEqual({
      jsonrpc: "2.0",
      error: { code: -32000, message: "Bad Request: Session ID required" },
      id: null,
    });
  });
});
