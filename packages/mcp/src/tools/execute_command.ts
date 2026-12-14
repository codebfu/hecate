// Copyright (C) 2026 Gaultier HUBERT
// SPDX-License-Identifier: GPL-3.0-or-later

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { HecateApiClient } from "../client.js";
import { findToolSpec } from "./specs.js";
import { maxOutputBytesSchema, presentCommandDetail } from "./get_command.js";
import { formatUntrustedToolResult } from "./untrusted.js";

export const executeCommandInputSchema = z.object({
  machine_id: z.string().uuid(),
  command_name: z.string().min(1),
  params: z.record(z.string(), z.unknown()).default({}),
  wait: z.boolean().default(false),
  wait_timeout_secs: z.number().int().min(1).max(300).optional(),
  /** With wait=true: keep only the last N bytes of stdout/stderr (see get_command). */
  max_output_bytes: maxOutputBytesSchema,
});

export function registerExecuteCommandTool(server: McpServer, client: HecateApiClient) {
  const spec = findToolSpec("execute_command")!;

  server.registerTool(
    spec.name,
    {
      description:
        "Enqueue a command on a machine (async by default: poll get_command). Params depend on command_name; " +
        "read hecate://skill/execute-command for shell.run, system.reboot, file.*, desktop.*, android.*, helper.install and proxmox.*. " +
        "Never put sudo/pkexec/runas in argv: set params.elevated=true. Upload files with create_upload_url, then file.push.",
      inputSchema: executeCommandInputSchema,
      annotations: spec.annotations,
    },
    async ({ machine_id, command_name, params, wait, wait_timeout_secs, max_output_bytes }) => {
      const enqueued = await client.executeCommand({
        machine_id,
        command_name,
        params,
      });

      if (!wait) {
        return {
          content: [{ type: "text", text: JSON.stringify(enqueued, null, 2) }],
        };
      }

      const detail = await client.getCommand(
        enqueued.command_id,
        true,
        wait_timeout_secs,
      );
      const { metadata, untrustedOutput } = presentCommandDetail(detail, max_output_bytes);
      return formatUntrustedToolResult(metadata, untrustedOutput);
    },
  );

  return spec;
}
