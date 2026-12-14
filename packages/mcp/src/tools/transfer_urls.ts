// Copyright (C) 2026 Gaultier HUBERT
// SPDX-License-Identifier: GPL-3.0-or-later

/** Options shared by tools that hand out transfer URLs. */
export interface TransferUrlOptions {
  /**
   * Public origin that routes `/api/v1/transfers/*` to the Hecate API
   * (`HECATE_TRANSFER_BASE_URL`, else `HECATE_PUBLIC_BASE_URL`, else the initialize Host).
   */
  transferBaseUrl?: string;
}

export function absoluteTransferUrl(baseUrl: string | undefined, path: string): string {
  const base = baseUrl?.trim().replace(/\/$/, "");
  if (!base) {
    throw new Error(
      "Transfer URLs are unavailable: the MCP server has no public base URL " +
        "(set HECATE_PUBLIC_BASE_URL or HECATE_TRANSFER_BASE_URL).",
    );
  }
  if (!path.startsWith("/")) {
    throw new Error("transfer path must be absolute");
  }
  return `${base}${path}`;
}

export function curlUploadCommand(uploadUrl: string): string {
  return `curl -fsS -T <local_path> "${uploadUrl}"`;
}

export function curlDownloadCommand(downloadUrl: string): string {
  return `curl -fsS -o <local_path> "${downloadUrl}"`;
}

/** One-line JSON for tool results: compact keeps the model context small. */
export function compactJsonResult(value: unknown): { content: Array<{ type: "text"; text: string }> } {
  return { content: [{ type: "text", text: JSON.stringify(value) }] };
}
