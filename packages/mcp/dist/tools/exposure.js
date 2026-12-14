// Copyright (C) 2026 Gaultier HUBERT
// SPDX-License-Identifier: GPL-3.0-or-later
import { getParseErrorMessage, normalizeObjectSchema, safeParseAsync, } from "@modelcontextprotocol/sdk/server/zod-compat.js";
import { toJsonSchemaCompat } from "@modelcontextprotocol/sdk/server/zod-json-schema-compat.js";
import { z } from "zod";
import { CORE_TOOL_NAMES, META_TOOL_NAMES, findToolSpec } from "./specs.js";
import { compactJsonResult } from "./transfer_urls.js";
const ALLOWLIST_WILDCARD = "*";
const RIGHTS_CACHE_TTL_MS = 15_000;
const ONE_LINE_MAX_CHARS = 160;
/**
 * Record every tool registered on `server` from now on. Wraps the public `registerTool`
 * so the catalog sees exactly the schema and handler the SDK uses for direct calls.
 */
export function captureToolRegistrations(server) {
    const catalog = new Map();
    const original = server.registerTool.bind(server);
    const patched = (...args) => {
        const registered = original(...args);
        catalog.set(args[0], registered);
        return registered;
    };
    server.registerTool = patched;
    return catalog;
}
function listAllows(list, name) {
    return list.includes(ALLOWLIST_WILDCARD) || list.includes(name);
}
/** Mirror of the Rust API allowlist checks for a tool's required access. */
export function isToolAllowed(access, rights) {
    if (!access) {
        return false; // deny by default: unknown tools are never exposed
    }
    switch (access.kind) {
        case "identity":
            return true;
        case "commands":
            if (!access.anyOf) {
                return rights.allowedCommands.length > 0;
            }
            return access.anyOf.some((command) => listAllows(rights.allowedCommands, command));
        case "admin":
            return listAllows(rights.allowedAdminCommands, access.command);
        case "platform":
            return listAllows(rights.allowedCommands, access.command);
    }
}
/** Effective rights of the session identity, cached briefly to avoid an API call per search. */
export function createRightsProvider(client, ttlMs = RIGHTS_CACHE_TTL_MS) {
    let cached;
    return {
        async get() {
            const now = Date.now();
            if (cached && now - cached.at < ttlMs) {
                return cached.value;
            }
            const report = await client.getSelfEffectiveRights();
            const value = {
                allowedCommands: report.allowed_commands ?? [],
                allowedAdminCommands: report.allowed_admin_commands ?? [],
            };
            cached = { at: now, value };
            return value;
        },
    };
}
export function oneLine(description) {
    const text = (description ?? "").replace(/\s+/g, " ").trim();
    const sentence = text.split(/(?<=[.!?])\s/)[0] ?? text;
    return sentence.length > ONE_LINE_MAX_CHARS
        ? `${sentence.slice(0, ONE_LINE_MAX_CHARS - 1)}…`
        : sentence;
}
function queryTokens(query) {
    const tokens = query
        .toLowerCase()
        .split(/[^a-z0-9]+/)
        .filter((token) => token.length > 1);
    // Naive singularisation so "grants" matches "grant", "machines" matches "machine".
    return [...new Set(tokens.flatMap((t) => (t.endsWith("s") && t.length > 3 ? [t, t.slice(0, -1)] : [t])))];
}
/** Rank candidates by keyword overlap with the tool name (strong) and description (weak). */
export function rankTools(candidates, query) {
    const normalized = query.trim().toLowerCase();
    if (!normalized) {
        return [...candidates].sort((a, b) => a.name.localeCompare(b.name));
    }
    const tokens = queryTokens(normalized);
    const scored = candidates.map((candidate) => {
        const words = candidate.name.split("_");
        const description = candidate.description.toLowerCase();
        let score = candidate.name === normalized ? 100 : 0;
        for (const token of tokens) {
            if (words.includes(token)) {
                score += 10;
            }
            else if (candidate.name.includes(token)) {
                score += 6;
            }
            if (description.includes(token)) {
                score += 2;
            }
        }
        return { candidate, score };
    });
    return scored
        .filter((entry) => entry.score > 0)
        .sort((a, b) => b.score - a.score || a.candidate.name.localeCompare(b.candidate.name))
        .map((entry) => entry.candidate);
}
export function toolInputJsonSchema(tool) {
    const schema = normalizeObjectSchema(tool.inputSchema);
    return schema
        ? toJsonSchemaCompat(schema, { strictUnions: true, pipeStrategy: "input" })
        : { type: "object", properties: {} };
}
const META_SET = new Set(META_TOOL_NAMES);
const CORE_SET = new Set(CORE_TOOL_NAMES);
function notPermitted(name) {
    return new Error(`Unknown tool or not permitted: ${name}. Use search_tools to find available tools.`);
}
/**
 * Switch `server` to core exposure: register the meta-tools and hide every other
 * non-core tool from tools/list.
 */
export function enableCoreToolExposure(server, catalog, rights, options = {}) {
    const revealDescribedTools = options.revealDescribedTools ?? true;
    async function authorizedTool(name) {
        const tool = catalog.get(name);
        if (!tool || META_SET.has(name)) {
            throw notPermitted(name);
        }
        const snapshot = await rights.get();
        if (!isToolAllowed(findToolSpec(name)?.access, snapshot)) {
            throw notPermitted(name);
        }
        return tool;
    }
    const searchSpec = findToolSpec("search_tools");
    server.registerTool(searchSpec.name, {
        description: "Find Hecate tools not shown in tools/list (admin, authz, audit, queue, repository, permission requests, …). " +
            "Returns names and one-line summaries; then describe_tool for the schema and call_tool to invoke. Empty query lists all.",
        inputSchema: z.object({
            query: z.string().max(200).default(""),
            limit: z.number().int().min(1).max(60).default(10),
        }),
        annotations: searchSpec.annotations,
    }, async ({ query, limit }) => {
        const snapshot = await rights.get();
        const candidates = [];
        for (const [name, tool] of catalog) {
            if (META_SET.has(name) || tool.enabled) {
                continue; // only hidden tools
            }
            if (!isToolAllowed(findToolSpec(name)?.access, snapshot)) {
                continue;
            }
            candidates.push({ name, description: oneLine(tool.description) });
        }
        const ranked = rankTools(candidates, query);
        return compactJsonResult({
            tools: ranked.slice(0, limit),
            total_matches: ranked.length,
        });
    });
    const describeSpec = findToolSpec("describe_tool");
    server.registerTool(describeSpec.name, {
        description: "Full description and JSON input schema of one Hecate tool (from search_tools). The tool may then appear in tools/list; otherwise use call_tool.",
        inputSchema: z.object({ name: z.string().min(1).max(100) }),
        annotations: describeSpec.annotations,
    }, async ({ name }) => {
        const tool = await authorizedTool(name);
        let revealed = tool.enabled;
        if (revealDescribedTools && !tool.enabled) {
            tool.enable(); // SDK emits notifications/tools/list_changed when connected
            revealed = true;
        }
        return compactJsonResult({
            name,
            description: tool.description ?? "",
            input_schema: toolInputJsonSchema(tool),
            annotations: tool.annotations,
            directly_callable: revealed,
        });
    });
    const callSpec = findToolSpec("call_tool");
    server.registerTool(callSpec.name, {
        description: "Invoke any Hecate tool you are allowed to use by name (see search_tools / describe_tool). " +
            "Arguments are validated against that tool's schema; authorization, approvals and audit are identical to a direct call.",
        inputSchema: z.object({
            name: z.string().min(1).max(100),
            arguments: z.record(z.string(), z.unknown()).default({}),
        }),
        annotations: callSpec.annotations,
    }, async ({ name, arguments: args }, extra) => {
        const tool = await authorizedTool(name);
        let parsedArgs = args;
        if (tool.inputSchema) {
            const schema = normalizeObjectSchema(tool.inputSchema) ?? tool.inputSchema;
            const parsed = await safeParseAsync(schema, args);
            if (!parsed.success) {
                throw new Error(`Invalid arguments for tool ${name}: ${getParseErrorMessage(parsed.error)}. Use describe_tool to see its schema.`);
            }
            parsedArgs = parsed.data;
        }
        const handler = tool.handler;
        return handler(parsedArgs, extra);
    });
    for (const [name, tool] of catalog) {
        if (!CORE_SET.has(name) && !META_SET.has(name)) {
            tool.disable();
        }
    }
}
//# sourceMappingURL=exposure.js.map