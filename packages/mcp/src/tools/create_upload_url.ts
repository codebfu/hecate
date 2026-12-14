// Copyright (C) 2026 Gaultier HUBERT
// SPDX-License-Identifier: GPL-3.0-or-later

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { HecateApiClient } from "../client.js";
import { findToolSpec } from "./specs.js";
import {
  absoluteTransferUrl,
  compactJsonResult,
  curlUploadCommand,
  type TransferUrlOptions,
} from "./transfer_urls.js";

export const createUploadUrlInputSchema = z.object({
  filename: z.string().min(1).max(255),
  size_bytes: z.number().int().positive().optional(),
  sha256: z
    .string()
    .regex(/^[0-9a-fA-F]{64}$/)
    .optional(),
});

export function registerCreateUploadUrlTool(
  server: McpServer,
  client: HecateApiClient,
  options: TransferUrlOptions = {},
) {
  const spec = findToolSpec("create_upload_url")!;

  server.registerTool(
    spec.name,
    {
      description:
        "Preferred way to stage a file for file.push / desktop.clipboard.set without putting bytes in the conversation. " +
        "Returns a single-use upload_url (~10 min) and a curl line: run it with your local shell, then call execute_command " +
        "file.push with { dest_path, artifact_id, sha256 }. Optional size_bytes/sha256 are enforced. See hecate://skill/file-commands.",
      inputSchema: createUploadUrlInputSchema,
      annotations: spec.annotations,
    },
    async ({ filename, size_bytes, sha256 }) => {
      const ticket = await client.createUploadTicket({
        filename,
        size_bytes,
        sha256: sha256?.toLowerCase(),
      });
      const uploadUrl = absoluteTransferUrl(options.transferBaseUrl, ticket.upload_path);
      return compactJsonResult({
        artifact_id: ticket.artifact_id,
        upload_url: uploadUrl,
        method: ticket.method,
        expires_at: ticket.expires_at,
        max_bytes: ticket.max_bytes,
        single_use: true,
        curl: curlUploadCommand(uploadUrl),
        next:
          "curl prints {artifact_id, sha256, size_bytes}; then execute_command file.push " +
          "{ dest_path, artifact_id, sha256 }. On Windows PowerShell use curl.exe.",
      });
    },
  );

  return spec;
}
