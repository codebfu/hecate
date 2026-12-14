// Copyright (C) 2026 Gaultier HUBERT
// SPDX-License-Identifier: GPL-3.0-or-later

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { HecateApiClient } from "../client.js";
import type { MachineSummary } from "../types.js";
import { findToolSpec } from "./specs.js";
import { splitMachineSummary } from "./get_machine.js";
import { formatUntrustedToolResult } from "./untrusted.js";

export const listMachinesInputSchema = z.object({
  view: z.enum(["compact", "full"]).default("compact"),
});

/**
 * Compact listing: server metadata (id, os, online, tags) plus the agent-reported
 * hostname as `name` under untrusted output.
 */
export function compactMachineListing(machines: MachineSummary[]): {
  metadata: { machines: Array<{ id: string; os: string; online: boolean; tags: string[] }> };
  untrusted: { machines: Array<{ id: string; name: string }> };
} {
  return {
    metadata: {
      machines: machines.map((machine) => ({
        id: machine.id,
        os: machine.os,
        online: machine.status === "online",
        tags: machine.tags,
      })),
    },
    untrusted: {
      machines: machines.map((machine) => ({ id: machine.id, name: machine.hostname })),
    },
  };
}

export function registerListMachinesTool(server: McpServer, client: HecateApiClient) {
  const spec = findToolSpec("list_machines")!;

  server.registerTool(
    spec.name,
    {
      description:
        "List machines you may target. view=compact (default): id, name, os, online, tags. " +
        "view=full adds agent versions, health, installable_helpers and agent_runtime elevation hints (or call get_machine).",
      inputSchema: listMachinesInputSchema,
      annotations: spec.annotations,
    },
    async ({ view }) => {
      const machines = await client.listMachines();
      if (view === "compact") {
        const { metadata, untrusted } = compactMachineListing(machines);
        return formatUntrustedToolResult(metadata, untrusted);
      }
      const split = machines.map((machine) => {
        const { metadata, untrustedOutput } = splitMachineSummary(machine);
        return {
          metadata,
          untrusted: { id: machine.id, ...untrustedOutput },
        };
      });
      return formatUntrustedToolResult(
        { machines: split.map((entry) => entry.metadata) },
        { machines: split.map((entry) => entry.untrusted) },
      );
    },
  );

  return spec;
}
