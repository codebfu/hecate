import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { HecateApiClient } from "../client.js";
import { type TransferUrlOptions } from "./transfer_urls.js";
export declare const downloadCommandArtifactInputSchema: z.ZodObject<{
    command_id: z.ZodString;
    mode: z.ZodDefault<z.ZodEnum<{
        content: "content";
        url: "url";
    }>>;
    source: z.ZodDefault<z.ZodEnum<{
        artifact: "artifact";
        stderr: "stderr";
        stdout: "stdout";
    }>>;
}, z.core.$strip>;
export declare function registerDownloadCommandArtifactTool(server: McpServer, client: HecateApiClient, options?: TransferUrlOptions): import("../types.js").RegisteredToolSpec;
//# sourceMappingURL=download_command_artifact.d.ts.map