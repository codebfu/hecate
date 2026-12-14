import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { HecateApiClient } from "../client.js";
import { type TransferUrlOptions } from "./transfer_urls.js";
export declare const createUploadUrlInputSchema: z.ZodObject<{
    filename: z.ZodString;
    size_bytes: z.ZodOptional<z.ZodNumber>;
    sha256: z.ZodOptional<z.ZodString>;
}, z.core.$strip>;
export declare function registerCreateUploadUrlTool(server: McpServer, client: HecateApiClient, options?: TransferUrlOptions): import("../types.js").RegisteredToolSpec;
//# sourceMappingURL=create_upload_url.d.ts.map