import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { HecateApiClient } from "./client.js";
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
export declare function parseToolExposureSetting(raw: string | undefined): ToolExposureSetting;
export declare function parseBooleanFlag(raw: string | undefined, fallback: boolean): boolean;
type SessionEntry = {
    transport: StreamableHTTPServerTransport;
    apiKeyHash: string;
};
/** Resolve MCP Host allowlist: explicit env wins; otherwise derive from public URL + loopback in dev. */
export declare function resolveAllowedHosts(env?: NodeJS.ProcessEnv): string[];
export declare function loadConfigFromEnv(): ServerConfig;
export declare function extractBearerToken(authHeader: string | undefined): string | undefined;
export declare function hashApiKey(apiKey: string): string;
export declare function verifySessionBearer(entry: SessionEntry, apiKey: string | undefined): boolean;
export interface McpServerOptions {
    publicBaseUrl?: string;
    transferBaseUrl?: string;
    /** Resolved mode for this session (default `full`). */
    toolExposure?: ToolExposure;
    revealDescribedTools?: boolean;
}
export declare function createMcpServer(apiClient: HecateApiClient, options?: McpServerOptions): McpServer;
/**
 * Resolve the session's tool exposure. With the default `identity` setting the API is
 * asked for the identity's `tool_exposure`; any failure falls back to `full` (legacy).
 */
export declare function resolveToolExposure(setting: ToolExposureSetting | undefined, apiClient: Pick<HecateApiClient, "getAiContext">): Promise<ToolExposure>;
export declare function hostHeaderValidation(allowedHostnames: string[]): (req: express.Request, res: express.Response, next: express.NextFunction) => void;
export declare function createApp(config: ServerConfig): import("express-serve-static-core").Express;
export declare function startServer(config?: ServerConfig): import("http").Server<typeof import("http").IncomingMessage, typeof import("http").ServerResponse>;
export {};
//# sourceMappingURL=index.d.ts.map