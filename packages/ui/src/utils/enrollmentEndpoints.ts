// Copyright (C) 2026 Gaultier HUBERT
// SPDX-License-Identifier: GPL-3.0-or-later

import type { ProxySummary } from "../api/client.js";

export const SERVER_ENDPOINT_ID = "server";

/** Where a new agent sends its enrollment (and later pull) requests. */
export interface EnrollmentEndpoint {
  id: string;
  label: string;
  /** Agent-facing base URL; null when the endpoint cannot be used yet. */
  url: string | null;
  /** Why the endpoint cannot be selected (shown next to the option). */
  disabledReason?: string;
}

/**
 * Enrollment targets: the Hecate server itself, then every non-revoked
 * Propylaea proxy. Proxies are only selectable when active and when an
 * agent-facing URL is known (PUBLIC_URL or administrator override).
 */
export function enrollmentEndpoints(
  serverUrl: string,
  proxies: ProxySummary[],
): EnrollmentEndpoint[] {
  const endpoints: EnrollmentEndpoint[] = [
    { id: SERVER_ENDPOINT_ID, label: `Hecate server — ${serverUrl}`, url: serverUrl },
  ];
  const usable = proxies
    .filter((proxy) => proxy.state !== "revoked")
    .sort((a, b) => a.hostname.localeCompare(b.hostname));
  for (const proxy of usable) {
    const url = proxy.agent_url?.trim() || null;
    let disabledReason: string | undefined;
    if (proxy.state !== "active") {
      disabledReason = "pending approval";
    } else if (!url) {
      disabledReason = "no agent URL (set PUBLIC_URL or an override)";
    }
    endpoints.push({
      id: proxy.id,
      label: `Proxy ${proxy.hostname}${url ? ` — ${url}` : ""}`,
      url: disabledReason ? null : url,
      disabledReason,
    });
  }
  return endpoints;
}

/** URL of the selected endpoint, falling back to the server when unusable. */
export function selectedEndpointUrl(endpoints: EnrollmentEndpoint[], selectedId: string): string {
  const selected = endpoints.find((endpoint) => endpoint.id === selectedId);
  return selected?.url ?? endpoints[0]?.url ?? "";
}
