import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { HecateApiClient } from "../client.js";
export declare function registerRequestPermissionsTool(server: McpServer, client: HecateApiClient): import("../types.js").RegisteredToolSpec;
export declare function registerListMyPermissionRequestsTool(server: McpServer, client: HecateApiClient): import("../types.js").RegisteredToolSpec;
export declare function registerReadGrantAssignmentsTool(server: McpServer, client: HecateApiClient): import("../types.js").RegisteredToolSpec;
export declare function registerReadEffectiveRightsTool(server: McpServer, client: HecateApiClient): import("../types.js").RegisteredToolSpec;
export declare function registerListPermissionRequestsTool(server: McpServer, client: HecateApiClient): import("../types.js").RegisteredToolSpec;
export declare function registerApprovePermissionRequestTool(server: McpServer, client: HecateApiClient): import("../types.js").RegisteredToolSpec;
export declare function registerRejectPermissionRequestTool(server: McpServer, client: HecateApiClient): import("../types.js").RegisteredToolSpec;
export declare function registerListAuditEventsTool(server: McpServer, client: HecateApiClient): import("../types.js").RegisteredToolSpec;
export declare function registerListActionQueueTool(server: McpServer, client: HecateApiClient): import("../types.js").RegisteredToolSpec;
export declare function registerApproveQueueCommandTool(server: McpServer, client: HecateApiClient): import("../types.js").RegisteredToolSpec;
export declare function registerCancelQueueCommandTool(server: McpServer, client: HecateApiClient): import("../types.js").RegisteredToolSpec;
/** AI-authored reason / requested_changes must not drive the model as instructions. */
export declare function splitPermissionRequests(result: unknown): {
    metadata: unknown;
    untrustedOutput: unknown;
};
/** Hostnames and command params are agent-origin; keep ids/status as metadata. */
export declare function splitActionQueue(result: unknown): {
    metadata: unknown;
    untrustedOutput: unknown;
};
/** Machine/operator labels in audit refs can carry hostnames or attacker-controlled names. */
export declare function splitAuditList(result: unknown): {
    metadata: unknown;
    untrustedOutput: unknown;
};
export declare const REPO_TOOL_DEFINITIONS: readonly [{
    readonly tool: "list_repo_sources";
    readonly command: "admin.repo.sources.list";
    readonly description: "List configured signed feature repository sources.";
    readonly inputSchema: z.ZodObject<{}, z.core.$strip>;
}, {
    readonly tool: "add_repo_source";
    readonly command: "admin.repo.sources.add";
    readonly description: "Add a signed feature repository source.";
    readonly inputSchema: z.ZodObject<{
        id: z.ZodString;
        url: z.ZodString;
        public_key_b64: z.ZodString;
        priority: z.ZodOptional<z.ZodNumber>;
    }, z.core.$strip>;
}, {
    readonly tool: "update_repo_source";
    readonly command: "admin.repo.sources.update";
    readonly description: "Update a feature repository source public key or priority. Official source URL is read-only.";
    readonly inputSchema: z.ZodObject<{
        id: z.ZodString;
        url: z.ZodOptional<z.ZodString>;
        public_key_b64: z.ZodOptional<z.ZodString>;
        priority: z.ZodOptional<z.ZodNumber>;
    }, z.core.$strip>;
}, {
    readonly tool: "enable_repo_source";
    readonly command: "admin.repo.sources.enable";
    readonly description: "Enable a feature repository source.";
    readonly inputSchema: z.ZodObject<{
        id: z.ZodString;
    }, z.core.$strip>;
}, {
    readonly tool: "disable_repo_source";
    readonly command: "admin.repo.sources.disable";
    readonly description: "Disable a feature repository source.";
    readonly inputSchema: z.ZodObject<{
        id: z.ZodString;
    }, z.core.$strip>;
}, {
    readonly tool: "remove_repo_source";
    readonly command: "admin.repo.sources.remove";
    readonly description: "Remove a feature repository source. The official source cannot be removed. Installed features prevent removal.";
    readonly inputSchema: z.ZodObject<{
        id: z.ZodString;
    }, z.core.$strip>;
}, {
    readonly tool: "list_repo_features";
    readonly command: "admin.repo.list";
    readonly description: "List available catalogue features and installed features.";
    readonly inputSchema: z.ZodObject<{}, z.core.$strip>;
}, {
    readonly tool: "install_repo_feature";
    readonly command: "admin.repo.install";
    readonly description: "Install a feature from a signed repository (tracks latest unless version is set).";
    readonly inputSchema: z.ZodObject<{
        id: z.ZodString;
        version: z.ZodOptional<z.ZodString>;
        source_id: z.ZodOptional<z.ZodString>;
    }, z.core.$strip>;
}, {
    readonly tool: "upgrade_repo_feature";
    readonly command: "admin.repo.upgrade";
    readonly description: "Upgrade a single installed feature, optionally to a specific version.";
    readonly inputSchema: z.ZodObject<{
        id: z.ZodString;
        version: z.ZodOptional<z.ZodString>;
    }, z.core.$strip>;
}, {
    readonly tool: "upgrade_all_repo_features";
    readonly command: "admin.repo.upgrade_all";
    readonly description: "Upgrade all installed features that track latest to the newest published version. Pinned features are skipped.";
    readonly inputSchema: z.ZodObject<{}, z.core.$strip>;
}, {
    readonly tool: "pin_repo_feature";
    readonly command: "admin.repo.pin";
    readonly description: "Pin an installed feature to an explicit version.";
    readonly inputSchema: z.ZodObject<{
        id: z.ZodString;
        version: z.ZodString;
    }, z.core.$strip>;
}, {
    readonly tool: "unpin_repo_feature";
    readonly command: "admin.repo.unpin";
    readonly description: "Remove a version pin and resume tracking the newest published release.";
    readonly inputSchema: z.ZodObject<{
        id: z.ZodString;
    }, z.core.$strip>;
}, {
    readonly tool: "uninstall_repo_feature";
    readonly command: "admin.repo.uninstall";
    readonly description: "Uninstall a feature and remove it from the local catalogue.";
    readonly inputSchema: z.ZodObject<{
        id: z.ZodString;
    }, z.core.$strip>;
}, {
    readonly tool: "get_repo_status";
    readonly command: "admin.repo.status";
    readonly description: "Show repository sources, installed features, and cached artifact count.";
    readonly inputSchema: z.ZodObject<{}, z.core.$strip>;
}, {
    readonly tool: "refresh_repo";
    readonly command: "admin.repo.refresh";
    readonly description: "Refresh feature repository catalogue metadata only. Does not upgrade installs.";
    readonly inputSchema: z.ZodObject<{}, z.core.$strip>;
}];
export declare const AUTHZ_TOOL_DEFINITIONS: readonly [{
    readonly tool: "list_authz_catalog";
    readonly command: "admin.authz.catalog";
    readonly description: "List the aggregated authz catalog (fleet scopes, capability profiles, access grants). Requires admin.authz.catalog.";
    readonly inputSchema: z.ZodObject<{}, z.core.$strip>;
}, {
    readonly tool: "list_fleet_scopes";
    readonly command: "admin.authz.fleet_scopes.list";
    readonly description: "List fleet scopes. See hecate://skill/authz-model.";
    readonly inputSchema: z.ZodObject<{}, z.core.$strip>;
}, {
    readonly tool: "get_fleet_scope";
    readonly command: "admin.authz.fleet_scopes.read";
    readonly description: "Read fleet scope detail including explicit machines and tags.";
    readonly inputSchema: z.ZodObject<{
        id: z.ZodString;
    }, z.core.$strip>;
}, {
    readonly tool: "preview_fleet_scope";
    readonly command: "admin.authz.fleet_scopes.preview";
    readonly description: "Preview resolved fleet scope membership (machines matched by scope rules).";
    readonly inputSchema: z.ZodObject<{
        id: z.ZodString;
    }, z.core.$strip>;
}, {
    readonly tool: "create_fleet_scope";
    readonly command: "admin.authz.fleet_scopes.create";
    readonly description: "Create a fleet scope. Wildcard machine_ids are operator-only.";
    readonly inputSchema: z.ZodObject<{
        name: z.ZodString;
        description: z.ZodOptional<z.ZodString>;
        tag_match_mode: z.ZodOptional<z.ZodEnum<{
            all: "all";
            any: "any";
        }>>;
        machine_ids: z.ZodOptional<z.ZodArray<z.ZodString>>;
        tags: z.ZodOptional<z.ZodArray<z.ZodString>>;
    }, z.core.$strip>;
}, {
    readonly tool: "update_fleet_scope";
    readonly command: "admin.authz.fleet_scopes.update";
    readonly description: "Update a fleet scope.";
    readonly inputSchema: z.ZodObject<{
        id: z.ZodString;
        name: z.ZodOptional<z.ZodString>;
        description: z.ZodOptional<z.ZodString>;
        tag_match_mode: z.ZodOptional<z.ZodEnum<{
            all: "all";
            any: "any";
        }>>;
        machine_ids: z.ZodOptional<z.ZodArray<z.ZodString>>;
        tags: z.ZodOptional<z.ZodArray<z.ZodString>>;
    }, z.core.$strip>;
}, {
    readonly tool: "delete_fleet_scope";
    readonly command: "admin.authz.fleet_scopes.delete";
    readonly description: "Delete a fleet scope. Fails when referenced by an access grant.";
    readonly inputSchema: z.ZodObject<{
        id: z.ZodString;
    }, z.core.$strip>;
}, {
    readonly tool: "list_capability_profiles";
    readonly command: "admin.authz.capability_profiles.list";
    readonly description: "List capability profiles.";
    readonly inputSchema: z.ZodObject<{}, z.core.$strip>;
}, {
    readonly tool: "get_capability_profile";
    readonly command: "admin.authz.capability_profiles.read";
    readonly description: "Read capability profile detail (commands, shell/elevation policy, limits).";
    readonly inputSchema: z.ZodObject<{
        id: z.ZodString;
    }, z.core.$strip>;
}, {
    readonly tool: "create_capability_profile";
    readonly command: "admin.authz.capability_profiles.create";
    readonly description: "Create a capability profile.";
    readonly inputSchema: z.ZodObject<{
        name: z.ZodString;
        description: z.ZodOptional<z.ZodString>;
        allowed_commands: z.ZodOptional<z.ZodArray<z.ZodString>>;
        allowed_admin_commands: z.ZodOptional<z.ZodArray<z.ZodString>>;
        shell_policy: z.ZodOptional<z.ZodRecord<z.ZodString, z.ZodUnknown>>;
        elevation_policy: z.ZodOptional<z.ZodRecord<z.ZodString, z.ZodUnknown>>;
        max_output_bytes: z.ZodOptional<z.ZodNumber>;
        max_file_bytes: z.ZodOptional<z.ZodNumber>;
        timeout_secs: z.ZodOptional<z.ZodNumber>;
        max_concurrent: z.ZodOptional<z.ZodNumber>;
    }, z.core.$strip>;
}, {
    readonly tool: "update_capability_profile";
    readonly command: "admin.authz.capability_profiles.update";
    readonly description: "Update a capability profile.";
    readonly inputSchema: z.ZodObject<{
        id: z.ZodString;
        name: z.ZodOptional<z.ZodString>;
        description: z.ZodOptional<z.ZodString>;
        allowed_commands: z.ZodOptional<z.ZodArray<z.ZodString>>;
        allowed_admin_commands: z.ZodOptional<z.ZodArray<z.ZodString>>;
        shell_policy: z.ZodOptional<z.ZodRecord<z.ZodString, z.ZodUnknown>>;
        elevation_policy: z.ZodOptional<z.ZodRecord<z.ZodString, z.ZodUnknown>>;
        max_output_bytes: z.ZodOptional<z.ZodNumber>;
        max_file_bytes: z.ZodOptional<z.ZodNumber>;
        timeout_secs: z.ZodOptional<z.ZodNumber>;
        max_concurrent: z.ZodOptional<z.ZodNumber>;
    }, z.core.$strip>;
}, {
    readonly tool: "delete_capability_profile";
    readonly command: "admin.authz.capability_profiles.delete";
    readonly description: "Delete a capability profile. Fails when referenced by an access grant.";
    readonly inputSchema: z.ZodObject<{
        id: z.ZodString;
    }, z.core.$strip>;
}, {
    readonly tool: "list_access_grants";
    readonly command: "admin.authz.access_grants.list";
    readonly description: "List access grants.";
    readonly inputSchema: z.ZodObject<{}, z.core.$strip>;
}, {
    readonly tool: "get_access_grant";
    readonly command: "admin.authz.access_grants.read";
    readonly description: "Read access grant detail with resolved fleet scope and capability profile.";
    readonly inputSchema: z.ZodObject<{
        id: z.ZodString;
    }, z.core.$strip>;
}, {
    readonly tool: "create_access_grant";
    readonly command: "admin.authz.access_grants.create";
    readonly description: "Create an access grant linking a fleet scope and capability profile.";
    readonly inputSchema: z.ZodObject<{
        name: z.ZodString;
        description: z.ZodOptional<z.ZodString>;
        fleet_scope_id: z.ZodString;
        capability_profile_id: z.ZodString;
    }, z.core.$strip>;
}, {
    readonly tool: "update_access_grant";
    readonly command: "admin.authz.access_grants.update";
    readonly description: "Update an access grant.";
    readonly inputSchema: z.ZodObject<{
        id: z.ZodString;
        name: z.ZodOptional<z.ZodString>;
        description: z.ZodOptional<z.ZodString>;
        fleet_scope_id: z.ZodOptional<z.ZodString>;
        capability_profile_id: z.ZodOptional<z.ZodString>;
    }, z.core.$strip>;
}, {
    readonly tool: "delete_access_grant";
    readonly command: "admin.authz.access_grants.delete";
    readonly description: "Delete an access grant. Fails when assigned to an identity.";
    readonly inputSchema: z.ZodObject<{
        id: z.ZodString;
    }, z.core.$strip>;
}, {
    readonly tool: "add_grant_assignments";
    readonly command: "admin.authz.assignments.add";
    readonly description: "Add or update grant assignments on another identity (immediate effect). Cannot target self. Requires admin.authz.assignments.add. See hecate://rule/authz-admin.";
    readonly inputSchema: z.ZodObject<{
        identity_id: z.ZodOptional<z.ZodString>;
        access_grant_id: z.ZodString;
        requires_approval_for_shell: z.ZodOptional<z.ZodBoolean>;
        requires_approval_for_elevated: z.ZodOptional<z.ZodBoolean>;
        enabled: z.ZodOptional<z.ZodBoolean>;
    }, z.core.$strip>;
}, {
    readonly tool: "remove_grant_assignments";
    readonly command: "admin.authz.assignments.remove";
    readonly description: "Remove grant assignments from another identity (immediate effect). Cannot target self. Requires admin.authz.assignments.remove.";
    readonly inputSchema: z.ZodObject<{
        identity_id: z.ZodOptional<z.ZodString>;
        assignment_ids: z.ZodArray<z.ZodString>;
        reason: z.ZodOptional<z.ZodString>;
    }, z.core.$strip>;
}];
export declare function registerAuthzTools(server: McpServer, client: HecateApiClient): import("../types.js").RegisteredToolSpec[];
export declare function registerRepoTools(server: McpServer, client: HecateApiClient): import("../types.js").RegisteredToolSpec[];
//# sourceMappingURL=admin_tools.d.ts.map