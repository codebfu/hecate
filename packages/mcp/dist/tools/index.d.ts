import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { HecateApiClient } from "../client.js";
import type { TransferUrlOptions } from "./transfer_urls.js";
import type { RegisteredToolSpec } from "../types.js";
export declare function registerTools(server: McpServer, client: HecateApiClient, options?: TransferUrlOptions): RegisteredToolSpec[];
export { CORE_TOOL_NAMES, META_TOOL_NAMES, TOOL_SPECS } from "./specs.js";
//# sourceMappingURL=index.d.ts.map