// Copyright (C) 2026 Gaultier HUBERT
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from "vitest";
import { enrollmentLink } from "./enrollmentLink.js";

describe("enrollmentLink", () => {
  it("encodes server URL and token as query parameters", () => {
    const link = enrollmentLink("https://hecate.example:18443/", "tok+en/=");
    expect(link.startsWith("hecate-lampad://enroll?")).toBe(true);
    const query = new URLSearchParams(link.split("?")[1]);
    expect(query.get("server_url")).toBe("https://hecate.example:18443");
    expect(query.get("token")).toBe("tok+en/=");
    expect(query.has("tags")).toBe(false);
  });

  it("includes optional tags", () => {
    const link = enrollmentLink("https://h", "t", ["env:prod", "site:paris"]);
    expect(new URLSearchParams(link.split("?")[1]).get("tags")).toBe("env:prod,site:paris");
  });
});
