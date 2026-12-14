/**
 * Lazy tool exposure ("core" mode).
 *
 * In `core` mode, `tools/list` only returns the core tools and three meta-tools:
 * - `search_tools`: keyword search over hidden tools (name + one line, no schema);
 * - `describe_tool`: full description and input schema of one tool (and, by default,
 *   reveals it for this session via `notifications/tools/list_changed`);
 * - `call_tool`: validates arguments against the target schema and invokes the very same
 *   handler as a direct call, so the Rust API applies identical authz, approval and audit.
 *
 * Tools the identity is not allowed to call are never returned by the meta-tools.
 */
import type { McpServer, RegisteredTool } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { HecateApiClient } from "../client.js";
import type { ToolAccess } from "../types.js";
export type ToolCatalog = Map<string, RegisteredTool>;
/**
 * Record every tool registered on `server` from now on. Wraps the public `registerTool`
 * so the catalog sees exactly the schema and handler the SDK uses for direct calls.
 */
export declare function captureToolRegistrations(server: McpServer): ToolCatalog;
export interface RightsSnapshot {
    allowedCommands: string[];
    allowedAdminCommands: string[];
}
/** Mirror of the Rust API allowlist checks for a tool's required access. */
export declare function isToolAllowed(access: ToolAccess | undefined, rights: RightsSnapshot): boolean;
export interface RightsProvider {
    get(): Promise<RightsSnapshot>;
}
/** Effective rights of the session identity, cached briefly to avoid an API call per search. */
export declare function createRightsProvider(client: HecateApiClient, ttlMs?: number): RightsProvider;
export declare function oneLine(description: string | undefined): string;
export interface SearchCandidate {
    name: string;
    description: string;
}
/** Rank candidates by keyword overlap with the tool name (strong) and description (weak). */
export declare function rankTools(candidates: SearchCandidate[], query: string): SearchCandidate[];
export declare function toolInputJsonSchema(tool: RegisteredTool): unknown;
export interface CoreExposureOptions {
    /** Re-enable a tool for this session after `describe_tool` (sends tools/list_changed). */
    revealDescribedTools?: boolean;
}
/**
 * Switch `server` to core exposure: register the meta-tools and hide every other
 * non-core tool from tools/list.
 */
export declare function enableCoreToolExposure(server: McpServer, catalog: ToolCatalog, rights: RightsProvider, options?: CoreExposureOptions): void;
//# sourceMappingURL=exposure.d.ts.map