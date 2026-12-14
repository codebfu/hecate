// Copyright (C) 2026 Gaultier HUBERT
// SPDX-License-Identifier: GPL-3.0-or-later

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { HecateApiClient } from "../client.js";
import type { CommandDetail } from "../types.js";
import { findToolSpec } from "./specs.js";
import { formatUntrustedToolResult } from "./untrusted.js";

/** Upper bound for the optional per-stream output window. */
export const MAX_OUTPUT_WINDOW_BYTES = 4 * 1024 * 1024;

export const maxOutputBytesSchema = z.number().int().min(256).max(MAX_OUTPUT_WINDOW_BYTES).optional();

/** Split server metadata from agent-origin stdout/stderr. */
export function splitCommandDetail(command: CommandDetail): {
  metadata: Record<string, unknown>;
  untrustedOutput: { stdout?: string; stderr?: string } | null;
} {
  const { result, ...rest } = command;
  if (!result) {
    return { metadata: { ...rest }, untrustedOutput: null };
  }
  const { stdout, stderr, ...resultMeta } = result;
  return {
    metadata: { ...rest, result: resultMeta },
    untrustedOutput: { stdout, stderr },
  };
}

/** Last `maxBytes` UTF-8 bytes of `text`, never starting inside a multi-byte character. */
export function utf8Tail(text: string, maxBytes: number): { text: string; totalBytes: number } {
  const bytes = Buffer.from(text, "utf8");
  if (bytes.length <= maxBytes) {
    return { text, totalBytes: bytes.length };
  }
  let start = bytes.length - maxBytes;
  // Skip UTF-8 continuation bytes (0b10xxxxxx) so the tail decodes cleanly.
  while (start < bytes.length && (bytes[start]! & 0xc0) === 0x80) {
    start += 1;
  }
  return { text: bytes.subarray(start).toString("utf8"), totalBytes: bytes.length };
}

/**
 * Split a command detail and, when `maxOutputBytes` is set, keep only the tail of each
 * output stream. Truncation is reported in server metadata (`output`), with a pointer to
 * the full output via a download URL. Without `maxOutputBytes` the output is unchanged.
 */
export function presentCommandDetail(
  command: CommandDetail,
  maxOutputBytes?: number,
): { metadata: Record<string, unknown>; untrustedOutput: { stdout?: string; stderr?: string } | null } {
  const { metadata, untrustedOutput } = splitCommandDetail(command);
  if (maxOutputBytes === undefined || !untrustedOutput) {
    return { metadata, untrustedOutput };
  }
  const stdout = utf8Tail(untrustedOutput.stdout ?? "", maxOutputBytes);
  const stderr = utf8Tail(untrustedOutput.stderr ?? "", maxOutputBytes);
  const truncated = stdout.text !== (untrustedOutput.stdout ?? "") || stderr.text !== (untrustedOutput.stderr ?? "");
  if (!truncated) {
    return { metadata, untrustedOutput };
  }
  return {
    metadata: {
      ...metadata,
      output: {
        truncated: true,
        kept: "tail",
        max_output_bytes: maxOutputBytes,
        stdout_total_bytes: stdout.totalBytes,
        stderr_total_bytes: stderr.totalBytes,
        full_output: `download_command_artifact { command_id: "${command.command_id}", source: "stdout" | "stderr", mode: "url" }`,
      },
    },
    untrustedOutput: { stdout: stdout.text, stderr: stderr.text },
  };
}

export function registerGetCommandTool(server: McpServer, client: HecateApiClient) {
  const spec = findToolSpec("get_command")!;

  server.registerTool(
    spec.name,
    {
      description:
        "Get status and result of a command you own. Optional max_output_bytes keeps only the last N bytes of stdout and stderr " +
        '(reported as output.truncated with total sizes); fetch everything with download_command_artifact source="stdout"|"stderr", mode="url".',
      inputSchema: z.object({
        command_id: z.string().uuid(),
        max_output_bytes: maxOutputBytesSchema,
      }),
      annotations: spec.annotations,
    },
    async ({ command_id, max_output_bytes }) => {
      const command = await client.getCommand(command_id);
      const { metadata, untrustedOutput } = presentCommandDetail(command, max_output_bytes);
      return formatUntrustedToolResult(metadata, untrustedOutput);
    },
  );

  return spec;
}
