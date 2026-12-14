import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { HecateApiClient } from "../client.js";
import type { CommandDetail } from "../types.js";
/** Upper bound for the optional per-stream output window. */
export declare const MAX_OUTPUT_WINDOW_BYTES: number;
export declare const maxOutputBytesSchema: z.ZodOptional<z.ZodNumber>;
/** Split server metadata from agent-origin stdout/stderr. */
export declare function splitCommandDetail(command: CommandDetail): {
    metadata: Record<string, unknown>;
    untrustedOutput: {
        stdout?: string;
        stderr?: string;
    } | null;
};
/** Last `maxBytes` UTF-8 bytes of `text`, never starting inside a multi-byte character. */
export declare function utf8Tail(text: string, maxBytes: number): {
    text: string;
    totalBytes: number;
};
/**
 * Split a command detail and, when `maxOutputBytes` is set, keep only the tail of each
 * output stream. Truncation is reported in server metadata (`output`), with a pointer to
 * the full output via a download URL. Without `maxOutputBytes` the output is unchanged.
 */
export declare function presentCommandDetail(command: CommandDetail, maxOutputBytes?: number): {
    metadata: Record<string, unknown>;
    untrustedOutput: {
        stdout?: string;
        stderr?: string;
    } | null;
};
export declare function registerGetCommandTool(server: McpServer, client: HecateApiClient): import("../types.js").RegisteredToolSpec;
//# sourceMappingURL=get_command.d.ts.map