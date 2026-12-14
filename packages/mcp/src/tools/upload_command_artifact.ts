// Copyright (C) 2026 Gaultier HUBERT
// SPDX-License-Identifier: GPL-3.0-or-later

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { HecateApiClient } from "../client.js";
import { findToolSpec } from "./specs.js";

/** Above this size the URL flow is strongly preferred (inline still works for compatibility). */
export const INLINE_UPLOAD_RECOMMENDED_MAX_BYTES = 64 * 1024;

export const uploadCommandArtifactInputSchema = z.object({
  content_base64: z.string().min(1),
  sha256: z.string().length(64).optional(),
  filename: z.string().min(1).default("upload.bin"),
});

export function registerUploadCommandArtifactTool(server: McpServer, client: HecateApiClient) {
  const spec = findToolSpec("upload_command_artifact")!;

  server.registerTool(
    spec.name,
    {
      description:
        "Inline base64 upload, only for small text files (<= 64 KiB): the content stays in the conversation. " +
        "Prefer create_upload_url + local curl. Returns artifact_id and sha256 for file.push / desktop.clipboard.set. See hecate://skill/file-commands.",
      inputSchema: uploadCommandArtifactInputSchema,
      annotations: spec.annotations,
    },
    async ({ content_base64, sha256, filename }) => {
      const content = Buffer.from(content_base64, "base64");
      const stored = await client.uploadCommandArtifact(content, filename, sha256);
      const result =
        content.length > INLINE_UPLOAD_RECOMMENDED_MAX_BYTES
          ? {
              ...stored,
              notice:
                "Inline uploads above 64 KiB bloat the conversation; use create_upload_url + curl next time.",
            }
          : stored;
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
      };
    },
  );

  return spec;
}
