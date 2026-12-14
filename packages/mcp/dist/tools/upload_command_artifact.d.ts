import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { HecateApiClient } from "../client.js";
/** Above this size the URL flow is strongly preferred (inline still works for compatibility). */
export declare const INLINE_UPLOAD_RECOMMENDED_MAX_BYTES: number;
export declare const uploadCommandArtifactInputSchema: z.ZodObject<{
    content_base64: z.ZodString;
    sha256: z.ZodOptional<z.ZodString>;
    filename: z.ZodDefault<z.ZodString>;
}, z.core.$strip>;
export declare function registerUploadCommandArtifactTool(server: McpServer, client: HecateApiClient): import("../types.js").RegisteredToolSpec;
//# sourceMappingURL=upload_command_artifact.d.ts.map