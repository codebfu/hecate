// Copyright (C) 2026 Gaultier HUBERT
// SPDX-License-Identifier: GPL-3.0-or-later

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { HecateApiClient } from "../client.js";
import { findToolSpec } from "./specs.js";
import {
  absoluteTransferUrl,
  compactJsonResult,
  curlDownloadCommand,
  type TransferUrlOptions,
} from "./transfer_urls.js";
import { formatUntrustedToolResult } from "./untrusted.js";

export const downloadCommandArtifactInputSchema = z.object({
  command_id: z.string().uuid(),
  /** `content` (default, legacy): base64 in the result. `url`: single-use download URL + curl line. */
  mode: z.enum(["content", "url"]).default("content"),
  /** `artifact` (default): the command's output file. `stdout` / `stderr`: full stored output (url mode). */
  source: z.enum(["artifact", "stdout", "stderr"]).default("artifact"),
});

export function registerDownloadCommandArtifactTool(
  server: McpServer,
  client: HecateApiClient,
  options: TransferUrlOptions = {},
) {
  const spec = findToolSpec("download_command_artifact")!;

  server.registerTool(
    spec.name,
    {
      description:
        "Fetch the output of a completed command you own (file.pull, remote.download, screenshots, frames, clipboard image). " +
        'Prefer mode="url": returns a single-use download_url, size, sha256 and a curl line to run locally, so bytes stay out of the conversation. ' +
        'mode="content" (default) returns base64 inline. source="stdout"|"stderr" (url mode) fetches the full command output. See hecate://skill/file-commands.',
      inputSchema: downloadCommandArtifactInputSchema,
      annotations: spec.annotations,
    },
    async ({ command_id, mode, source }) => {
      if (mode === "url") {
        const ticket = await client.createDownloadTicket(command_id, source);
        const downloadUrl = absoluteTransferUrl(options.transferBaseUrl, ticket.download_path);
        // Server-authored metadata only (no agent-origin filename), so no untrusted wrapper.
        return compactJsonResult({
          command_id: ticket.command_id,
          source: ticket.source,
          download_url: downloadUrl,
          expires_at: ticket.expires_at,
          single_use: true,
          size_bytes: ticket.size_bytes,
          sha256: ticket.sha256,
          curl: curlDownloadCommand(downloadUrl),
        });
      }

      if (source !== "artifact") {
        throw new Error(
          `source="${source}" requires mode="url" (use get_command for inline output).`,
        );
      }
      const artifact = await client.downloadCommandArtifact(command_id);
      const { content_base64, ...metadata } = artifact;
      return formatUntrustedToolResult(metadata, { content_base64 });
    },
  );

  return spec;
}
