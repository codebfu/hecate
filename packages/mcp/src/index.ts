// Copyright (C) 2026 Gaultier HUBERT
// SPDX-License-Identifier: GPL-3.0-or-later

import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { isInitializeRequest } from "@modelcontextprotocol/sdk/types.js";
import { HecateApiClient } from "./client.js";
import { getServerIcons, resolvePublicBaseUrl } from "./icons.js";
import { registerResources } from "./resources/index.js";
import { registerTools } from "./tools/index.js";
import {
  captureToolRegistrations,
  createRightsProvider,
  enableCoreToolExposure,
} from "./tools/exposure.js";
import type { ToolExposure } from "./types.js";

/** `identity` follows each AI identity's `tool_exposure`; `full` / `core` force a mode. */
export type ToolExposureSetting = "identity" | ToolExposure;

export interface ServerConfig {
  port: number;
  host: string;
  apiBaseUrl: string;
  internalToken: string;
  allowedHosts: string[];
  /** Public origin for MCP icons (UI static assets), e.g. https://hecate.example:18443 */
  publicBaseUrl?: string;
  /** Origin routing /api/v1/transfers/* to the API (defaults to publicBaseUrl). */
  transferBaseUrl?: string;
  /** MCP_TOOL_EXPOSURE (default `identity`). */
  toolExposure?: ToolExposureSetting;
  /** MCP_REVEAL_DESCRIBED_TOOLS (default true): describe_tool adds the tool to tools/list. */
  revealDescribedTools?: boolean;
}

export function parseToolExposureSetting(raw: string | undefined): ToolExposureSetting {
  const value = raw?.trim().toLowerCase();
  return value === "full" || value === "core" ? value : "identity";
}

export function parseBooleanFlag(raw: string | undefined, fallback: boolean): boolean {
  const value = raw?.trim().toLowerCase();
  if (!value) {
    return fallback;
  }
  return !["0", "false", "no", "off"].includes(value);
}

type SessionEntry = {
  transport: StreamableHTTPServerTransport;
  apiKeyHash: string;
};

const LOOPBACK_HOSTS = ["127.0.0.1", "localhost", "[::1]"];

function hostnameFromPublicBaseUrl(publicBaseUrl: string | undefined): string | undefined {
  if (!publicBaseUrl?.trim()) {
    return undefined;
  }
  try {
    const hostname = new URL(publicBaseUrl.trim()).hostname.toLowerCase();
    return hostname || undefined;
  } catch {
    return undefined;
  }
}

/** Resolve MCP Host allowlist: explicit env wins; otherwise derive from public URL + loopback in dev. */
export function resolveAllowedHosts(env: NodeJS.ProcessEnv = process.env): string[] {
  const explicit = env.MCP_ALLOWED_HOSTS?.trim();
  if (explicit) {
    return explicit
      .split(",")
      .map((value) => value.trim())
      .filter(Boolean);
  }

  const hosts = new Set<string>();
  const publicHostname = hostnameFromPublicBaseUrl(env.HECATE_PUBLIC_BASE_URL);
  if (publicHostname) {
    hosts.add(publicHostname);
  } else {
    for (const host of LOOPBACK_HOSTS) {
      hosts.add(host);
    }
  }

  if (hosts.size === 0) {
    for (const host of LOOPBACK_HOSTS) {
      hosts.add(host);
    }
  }

  return [...hosts];
}

export function loadConfigFromEnv(): ServerConfig {
  return {
    port: Number(process.env.MCP_PORT ?? "3100"),
    host: process.env.MCP_HOST ?? "127.0.0.1",
    apiBaseUrl: process.env.HECATE_API_URL ?? "http://127.0.0.1:8080",
    internalToken: process.env.HECATE_INTERNAL_TOKEN ?? "",
    allowedHosts: resolveAllowedHosts(),
    publicBaseUrl: process.env.HECATE_PUBLIC_BASE_URL?.trim() || undefined,
    transferBaseUrl: process.env.HECATE_TRANSFER_BASE_URL?.trim() || undefined,
    toolExposure: parseToolExposureSetting(process.env.MCP_TOOL_EXPOSURE),
    revealDescribedTools: parseBooleanFlag(process.env.MCP_REVEAL_DESCRIBED_TOOLS, true),
  };
}

export function extractBearerToken(authHeader: string | undefined): string | undefined {
  if (!authHeader?.startsWith("Bearer ")) {
    return undefined;
  }
  const token = authHeader.slice("Bearer ".length).trim();
  return token.length > 0 ? token : undefined;
}

export function hashApiKey(apiKey: string): string {
  return createHash("sha256").update(apiKey).digest("hex");
}

export function verifySessionBearer(entry: SessionEntry, apiKey: string | undefined): boolean {
  if (!apiKey) {
    return false;
  }
  const expected = Buffer.from(entry.apiKeyHash, "utf8");
  const actual = Buffer.from(hashApiKey(apiKey), "utf8");
  if (expected.length !== actual.length) {
    return false;
  }
  return timingSafeEqual(expected, actual);
}

export interface McpServerOptions {
  publicBaseUrl?: string;
  transferBaseUrl?: string;
  /** Resolved mode for this session (default `full`). */
  toolExposure?: ToolExposure;
  revealDescribedTools?: boolean;
}

export function createMcpServer(
  apiClient: HecateApiClient,
  options: McpServerOptions = {},
): McpServer {
  const icons = options.publicBaseUrl ? getServerIcons(options.publicBaseUrl) : [];
  const server = new McpServer({
    name: "hecate-mcp",
    version: "0.1.0",
    ...(icons.length > 0 ? { icons } : {}),
  });

  const catalog = captureToolRegistrations(server);
  registerTools(server, apiClient, {
    transferBaseUrl: options.transferBaseUrl ?? options.publicBaseUrl,
  });
  if (options.toolExposure === "core") {
    enableCoreToolExposure(server, catalog, createRightsProvider(apiClient), {
      revealDescribedTools: options.revealDescribedTools,
    });
  }
  registerResources(server, apiClient);

  return server;
}

/**
 * Resolve the session's tool exposure. With the default `identity` setting the API is
 * asked for the identity's `tool_exposure`; any failure falls back to `full` (legacy).
 */
export async function resolveToolExposure(
  setting: ToolExposureSetting | undefined,
  apiClient: Pick<HecateApiClient, "getAiContext">,
): Promise<ToolExposure> {
  if (setting === "full" || setting === "core") {
    return setting;
  }
  try {
    const context = await apiClient.getAiContext();
    return context.identity?.tool_exposure === "core" ? "core" : "full";
  } catch {
    return "full";
  }
}

export function hostHeaderValidation(allowedHostnames: string[]) {
  return (req: express.Request, res: express.Response, next: express.NextFunction) => {
    const host = req.headers.host?.split(":")[0]?.toLowerCase();
    if (!host || !allowedHostnames.map((h) => h.toLowerCase()).includes(host)) {
      res.status(403).json({
        jsonrpc: "2.0",
        error: { code: -32000, message: "Forbidden: invalid Host header" },
        id: null,
      });
      return;
    }
    next();
  };
}

export function createApp(config: ServerConfig) {
  const app = express();
  app.use(express.json({ limit: "2mb" }));
  app.use(hostHeaderValidation(config.allowedHosts));

  const sessions = new Map<string, SessionEntry>();

  app.get("/health", (_req, res) => {
    res.json({ status: "ok", service: "hecate-mcp" });
  });

  app.post("/mcp", async (req, res) => {
    if (!config.internalToken) {
      res.status(503).json({
        jsonrpc: "2.0",
        error: { code: -32000, message: "MCP server misconfigured: missing internal token" },
        id: null,
      });
      return;
    }

    const apiKey = extractBearerToken(req.headers.authorization);
    if (!apiKey) {
      res.status(401).json({
        jsonrpc: "2.0",
        error: { code: -32000, message: "Unauthorized: Bearer API key required" },
        id: null,
      });
      return;
    }

    const sessionId = req.headers["mcp-session-id"] as string | undefined;
    let transport: StreamableHTTPServerTransport;

    if (sessionId && sessions.has(sessionId)) {
      const entry = sessions.get(sessionId)!;
      if (!verifySessionBearer(entry, apiKey)) {
        res.status(401).json({
          jsonrpc: "2.0",
          error: { code: -32000, message: "Unauthorized: Bearer API key mismatch" },
          id: null,
        });
        return;
      }
      transport = entry.transport;
    } else if (isInitializeRequest(req.body)) {
      // Accept initialize even when the client still sends a stale mcp-session-id
      // (common after an MCP process restart or client reconnect).
      transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => randomUUID(),
        onsessioninitialized: (newSessionId) => {
          sessions.set(newSessionId, {
            transport,
            apiKeyHash: hashApiKey(apiKey),
          });
        },
      });

      transport.onclose = () => {
        if (transport.sessionId) {
          sessions.delete(transport.sessionId);
        }
      };

      const apiClient = new HecateApiClient({
        baseUrl: config.apiBaseUrl,
        internalToken: config.internalToken,
        apiKey,
      });
      const publicBaseUrl = resolvePublicBaseUrl(
        config.publicBaseUrl,
        req.headers.host,
        typeof req.headers["x-forwarded-proto"] === "string"
          ? req.headers["x-forwarded-proto"]
          : undefined,
      );
      const toolExposure = await resolveToolExposure(config.toolExposure, apiClient);
      const server = createMcpServer(apiClient, {
        publicBaseUrl,
        transferBaseUrl: config.transferBaseUrl,
        toolExposure,
        revealDescribedTools: config.revealDescribedTools,
      });
      await server.connect(transport);
    } else if (sessionId) {
      // Spec: unknown Mcp-Session-Id → 404 so the client starts a new session.
      res.status(404).json({
        jsonrpc: "2.0",
        error: { code: -32001, message: "Session not found" },
        id: null,
      });
      return;
    } else {
      res.status(400).json({
        jsonrpc: "2.0",
        error: { code: -32000, message: "Bad Request: Session ID required" },
        id: null,
      });
      return;
    }

    await transport.handleRequest(req, res, req.body);
  });

  app.get("/mcp", async (req, res) => {
    const apiKey = extractBearerToken(req.headers.authorization);
    const sessionId = req.headers["mcp-session-id"] as string | undefined;
    if (!sessionId) {
      res.status(400).json({
        jsonrpc: "2.0",
        error: { code: -32000, message: "Bad Request: Session ID required" },
        id: null,
      });
      return;
    }
    if (!sessions.has(sessionId)) {
      res.status(404).json({
        jsonrpc: "2.0",
        error: { code: -32001, message: "Session not found" },
        id: null,
      });
      return;
    }

    const entry = sessions.get(sessionId)!;
    if (!verifySessionBearer(entry, apiKey)) {
      res.status(401).json({
        jsonrpc: "2.0",
        error: { code: -32000, message: "Unauthorized: Bearer API key required" },
        id: null,
      });
      return;
    }

    await entry.transport.handleRequest(req, res);
  });

  app.delete("/mcp", async (req, res) => {
    const apiKey = extractBearerToken(req.headers.authorization);
    const sessionId = req.headers["mcp-session-id"] as string | undefined;
    if (!sessionId) {
      res.status(400).json({
        jsonrpc: "2.0",
        error: { code: -32000, message: "Bad Request: Session ID required" },
        id: null,
      });
      return;
    }
    if (!sessions.has(sessionId)) {
      res.status(404).json({
        jsonrpc: "2.0",
        error: { code: -32001, message: "Session not found" },
        id: null,
      });
      return;
    }

    const entry = sessions.get(sessionId)!;
    if (!verifySessionBearer(entry, apiKey)) {
      res.status(401).json({
        jsonrpc: "2.0",
        error: { code: -32000, message: "Unauthorized: Bearer API key required" },
        id: null,
      });
      return;
    }

    await entry.transport.handleRequest(req, res);
  });

  return app;
}

export function startServer(config: ServerConfig = loadConfigFromEnv()) {
  const app = createApp(config);
  return app.listen(config.port, config.host, () => {
    console.log(`Hecate MCP listening on http://${config.host}:${config.port}/mcp`);
  });
}

import { pathToFileURL } from "node:url";

const entrypoint = process.argv[1] ? pathToFileURL(process.argv[1]).href : "";
if (entrypoint && import.meta.url === entrypoint) {
  startServer();
}
