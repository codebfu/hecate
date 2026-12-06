// Copyright (C) 2026 Gaultier HUBERT
// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from "vitest";
import QRCode from "qrcode";
import { qrSvgGeometry } from "./qrSvg.js";

/** Rasterize the path back into a module matrix (rectangles are 1 module high). */
function rasterize(size: number, path: string): Uint8Array {
  const grid = new Uint8Array(size * size);
  for (const match of path.matchAll(/M(\d+) (\d+)h(\d+)v1h-\d+z/g)) {
    const [col, row, width] = [Number(match[1]), Number(match[2]), Number(match[3])];
    for (let c = col; c < col + width; c += 1) grid[row * size + c] = 1;
  }
  return grid;
}

describe("qrSvgGeometry", () => {
  it("encodes exactly the QR module matrix", () => {
    const link = "hecate-lampad://enroll?server_url=https%3A%2F%2Fh.example&token=enr_abc";
    const { size, path } = qrSvgGeometry(link);
    const expected = QRCode.create(link, { errorCorrectionLevel: "M" }).modules;
    expect(size).toBe(expected.size);
    expect(Array.from(rasterize(size, path))).toEqual(Array.from(expected.data));
  });

  it("contains no data: URL or markup", () => {
    const { path } = qrSvgGeometry("hello");
    expect(path).toMatch(/^[Mhvz0-9 -]+$/);
  });
});
