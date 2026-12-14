// Copyright (C) 2026 Gaultier HUBERT
// SPDX-License-Identifier: GPL-3.0-or-later
function admin(command) {
    return { kind: "admin", command };
}
/** Uploaded artifacts are only consumable by these commands. */
const UPLOAD_ACCESS = {
    kind: "commands",
    anyOf: ["file.push", "desktop.clipboard.set"],
};
/** Always listed in `core` tool exposure mode (besides the meta-tools). */
export const CORE_TOOL_NAMES = [
    "list_machines",
    "get_machine",
    "execute_command",
    "get_command",
    "cancel_command",
    "create_upload_url",
    "download_command_artifact",
];
/** Lazy discovery / invocation tools, registered only in `core` mode. */
export const META_TOOL_NAMES = ["search_tools", "describe_tool", "call_tool"];
export const TOOL_SPECS = [
    {
        name: "list_machines",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: { kind: "identity" },
    },
    {
        name: "get_machine",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: { kind: "identity" },
    },
    {
        name: "get_command",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: { kind: "identity" },
    },
    {
        name: "list_commands",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: { kind: "identity" },
    },
    {
        name: "execute_command",
        annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false },
        access: { kind: "commands" },
    },
    {
        name: "cancel_command",
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
        access: { kind: "identity" },
    },
    {
        name: "request_permissions",
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
        access: { kind: "platform", command: "permissions.request" },
    },
    {
        name: "list_my_permission_requests",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: { kind: "platform", command: "permissions.requests.mine" },
    },
    {
        name: "list_authz_catalog",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: admin("admin.authz.catalog"),
    },
    {
        name: "list_fleet_scopes",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: admin("admin.authz.fleet_scopes.list"),
    },
    {
        name: "get_fleet_scope",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: admin("admin.authz.fleet_scopes.read"),
    },
    {
        name: "preview_fleet_scope",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: admin("admin.authz.fleet_scopes.preview"),
    },
    {
        name: "create_fleet_scope",
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
        access: admin("admin.authz.fleet_scopes.create"),
    },
    {
        name: "update_fleet_scope",
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
        access: admin("admin.authz.fleet_scopes.update"),
    },
    {
        name: "delete_fleet_scope",
        annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true },
        access: admin("admin.authz.fleet_scopes.delete"),
    },
    {
        name: "list_capability_profiles",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: admin("admin.authz.capability_profiles.list"),
    },
    {
        name: "get_capability_profile",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: admin("admin.authz.capability_profiles.read"),
    },
    {
        name: "create_capability_profile",
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
        access: admin("admin.authz.capability_profiles.create"),
    },
    {
        name: "update_capability_profile",
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
        access: admin("admin.authz.capability_profiles.update"),
    },
    {
        name: "delete_capability_profile",
        annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true },
        access: admin("admin.authz.capability_profiles.delete"),
    },
    {
        name: "list_access_grants",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: admin("admin.authz.access_grants.list"),
    },
    {
        name: "get_access_grant",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: admin("admin.authz.access_grants.read"),
    },
    {
        name: "create_access_grant",
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
        access: admin("admin.authz.access_grants.create"),
    },
    {
        name: "update_access_grant",
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
        access: admin("admin.authz.access_grants.update"),
    },
    {
        name: "delete_access_grant",
        annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true },
        access: admin("admin.authz.access_grants.delete"),
    },
    {
        name: "read_grant_assignments",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: admin("admin.authz.assignments.read"),
    },
    {
        name: "add_grant_assignments",
        annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false },
        access: admin("admin.authz.assignments.add"),
    },
    {
        name: "remove_grant_assignments",
        annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false },
        access: admin("admin.authz.assignments.remove"),
    },
    {
        name: "read_effective_rights",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: admin("admin.authz.effective_rights.read"),
    },
    {
        name: "list_permission_requests",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: admin("admin.permissions.requests.list"),
    },
    {
        name: "approve_permission_request",
        annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false },
        access: admin("admin.permissions.request.approve"),
    },
    {
        name: "reject_permission_request",
        annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true },
        access: admin("admin.permissions.request.reject"),
    },
    {
        name: "list_audit_events",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: admin("admin.audit.list"),
    },
    {
        name: "list_action_queue",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: admin("admin.queue.list"),
    },
    {
        name: "approve_queue_command",
        annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false },
        access: admin("admin.queue.approve"),
    },
    {
        name: "cancel_queue_command",
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
        access: admin("admin.queue.cancel"),
    },
    {
        name: "upload_command_artifact",
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
        access: UPLOAD_ACCESS,
    },
    {
        name: "download_command_artifact",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: { kind: "commands" },
    },
    {
        name: "create_upload_url",
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
        access: UPLOAD_ACCESS,
    },
    {
        name: "search_tools",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: { kind: "identity" },
    },
    {
        name: "describe_tool",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: { kind: "identity" },
    },
    {
        name: "call_tool",
        annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false },
        access: { kind: "identity" },
    },
    {
        name: "list_repo_sources",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: admin("admin.repo.sources.list"),
    },
    {
        name: "add_repo_source",
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
        access: admin("admin.repo.sources.add"),
    },
    {
        name: "update_repo_source",
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
        access: admin("admin.repo.sources.update"),
    },
    {
        name: "enable_repo_source",
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
        access: admin("admin.repo.sources.enable"),
    },
    {
        name: "disable_repo_source",
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
        access: admin("admin.repo.sources.disable"),
    },
    {
        name: "remove_repo_source",
        annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true },
        access: admin("admin.repo.sources.remove"),
    },
    {
        name: "list_repo_features",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: admin("admin.repo.list"),
    },
    {
        name: "install_repo_feature",
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
        access: admin("admin.repo.install"),
    },
    {
        name: "upgrade_repo_feature",
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
        access: admin("admin.repo.upgrade"),
    },
    {
        name: "upgrade_all_repo_features",
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
        access: admin("admin.repo.upgrade_all"),
    },
    {
        name: "pin_repo_feature",
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
        access: admin("admin.repo.pin"),
    },
    {
        name: "unpin_repo_feature",
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
        access: admin("admin.repo.unpin"),
    },
    {
        name: "uninstall_repo_feature",
        annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true },
        access: admin("admin.repo.uninstall"),
    },
    {
        name: "get_repo_status",
        annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
        access: admin("admin.repo.status"),
    },
    {
        name: "refresh_repo",
        annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
        access: admin("admin.repo.refresh"),
    },
];
export function findToolSpec(name) {
    return TOOL_SPECS.find((spec) => spec.name === name);
}
//# sourceMappingURL=specs.js.map