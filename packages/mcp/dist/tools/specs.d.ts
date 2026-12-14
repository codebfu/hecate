import type { RegisteredToolSpec } from "../types.js";
/** Always listed in `core` tool exposure mode (besides the meta-tools). */
export declare const CORE_TOOL_NAMES: readonly ["list_machines", "get_machine", "execute_command", "get_command", "cancel_command", "create_upload_url", "download_command_artifact"];
/** Lazy discovery / invocation tools, registered only in `core` mode. */
export declare const META_TOOL_NAMES: readonly ["search_tools", "describe_tool", "call_tool"];
export declare const TOOL_SPECS: RegisteredToolSpec[];
export declare function findToolSpec(name: string): RegisteredToolSpec | undefined;
//# sourceMappingURL=specs.d.ts.map