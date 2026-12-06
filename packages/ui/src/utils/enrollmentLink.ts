// Copyright (C) 2026 Gaultier HUBERT
// SPDX-License-Identifier: GPL-3.0-or-later

/** URI scheme handled by the Android lampad app (hecate-lampad-android). */
export const ENROLLMENT_LINK_SCHEME = "hecate-lampad";

/**
 * Deep link encoded in the enrollment QR code:
 * `hecate-lampad://enroll?server_url=<url>&token=<token>[&tags=a:b,c:d]`.
 */
export function enrollmentLink(serverUrl: string, token: string, tags: string[] = []): string {
  const params = new URLSearchParams();
  params.set("server_url", serverUrl.replace(/\/+$/, ""));
  params.set("token", token);
  if (tags.length > 0) {
    params.set("tags", tags.join(","));
  }
  return `${ENROLLMENT_LINK_SCHEME}://enroll?${params.toString()}`;
}
