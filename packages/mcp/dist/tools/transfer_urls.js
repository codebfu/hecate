// Copyright (C) 2026 Gaultier HUBERT
// SPDX-License-Identifier: GPL-3.0-or-later
export function absoluteTransferUrl(baseUrl, path) {
    const base = baseUrl?.trim().replace(/\/$/, "");
    if (!base) {
        throw new Error("Transfer URLs are unavailable: the MCP server has no public base URL " +
            "(set HECATE_PUBLIC_BASE_URL or HECATE_TRANSFER_BASE_URL).");
    }
    if (!path.startsWith("/")) {
        throw new Error("transfer path must be absolute");
    }
    return `${base}${path}`;
}
export function curlUploadCommand(uploadUrl) {
    return `curl -fsS -T <local_path> "${uploadUrl}"`;
}
export function curlDownloadCommand(downloadUrl) {
    return `curl -fsS -o <local_path> "${downloadUrl}"`;
}
/** One-line JSON for tool results: compact keeps the model context small. */
export function compactJsonResult(value) {
    return { content: [{ type: "text", text: JSON.stringify(value) }] };
}
//# sourceMappingURL=transfer_urls.js.map