import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { HecateApiClient } from "../client.js";
import type { MachineSummary } from "../types.js";
export declare const listMachinesInputSchema: z.ZodObject<{
    view: z.ZodDefault<z.ZodEnum<{
        compact: "compact";
        full: "full";
    }>>;
}, z.core.$strip>;
/**
 * Compact listing: server metadata (id, os, online, tags) plus the agent-reported
 * hostname as `name` under untrusted output.
 */
export declare function compactMachineListing(machines: MachineSummary[]): {
    metadata: {
        machines: Array<{
            id: string;
            os: string;
            online: boolean;
            tags: string[];
        }>;
    };
    untrusted: {
        machines: Array<{
            id: string;
            name: string;
        }>;
    };
};
export declare function registerListMachinesTool(server: McpServer, client: HecateApiClient): import("../types.js").RegisteredToolSpec;
//# sourceMappingURL=list_machines.d.ts.map