// Copyright (C) 2026 Gaultier HUBERT
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from "vitest";
import type { ProxySummary } from "../api/client.js";
import {
  enrollmentEndpoints,
  SERVER_ENDPOINT_ID,
  selectedEndpointUrl,
} from "./enrollmentEndpoints.js";

function proxy(overrides: Partial<ProxySummary>): ProxySummary {
  return {
    id: "p",
    hostname: "edge",
    state: "active",
    enrolled_at: "2026-12-01T00:00:00Z",
    ...overrides,
  };
}

describe("enrollmentEndpoints", () => {
  const server = "https://hecate.example:18443";

  it("lists the server first, then usable and unusable proxies", () => {
    const endpoints = enrollmentEndpoints(server, [
      proxy({ id: "b", hostname: "zeta", agent_url: "https://zeta.example" }),
      proxy({ id: "a", hostname: "alpha", agent_url: null }),
      proxy({ id: "c", hostname: "beta", state: "pending_approval", agent_url: "https://b.example" }),
      proxy({ id: "d", hostname: "gone", state: "revoked", agent_url: "https://gone.example" }),
    ]);
    expect(endpoints.map((endpoint) => endpoint.id)).toEqual([SERVER_ENDPOINT_ID, "a", "c", "b"]);
    expect(endpoints[0].url).toBe(server);
    expect(endpoints[1]).toMatchObject({ url: null, disabledReason: expect.stringContaining("PUBLIC_URL") });
    expect(endpoints[2]).toMatchObject({ url: null, disabledReason: "pending approval" });
    expect(endpoints[3]).toMatchObject({ url: "https://zeta.example", disabledReason: undefined });
  });

  it("resolves the selected URL with server fallback", () => {
    const endpoints = enrollmentEndpoints(server, [
      proxy({ id: "ok", agent_url: "https://edge.example" }),
      proxy({ id: "nourl", hostname: "other", agent_url: "" }),
    ]);
    expect(selectedEndpointUrl(endpoints, "ok")).toBe("https://edge.example");
    expect(selectedEndpointUrl(endpoints, "nourl")).toBe(server);
    expect(selectedEndpointUrl(endpoints, "missing")).toBe(server);
  });
});
