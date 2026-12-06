// Copyright (C) 2026 Gaultier HUBERT
// SPDX-License-Identifier: GPL-3.0-or-later

import QRCode from "qrcode";

/** QR code geometry rendered as one SVG path (one unit square per dark module). */
export interface QrSvgGeometry {
  /** Modules per side (without quiet zone). */
  size: number;
  /** SVG path data in module units. */
  path: string;
}

/**
 * Encode `text` as a QR code path. Rendered inline as an `<svg>` element, so it
 * works under the server CSP (`default-src 'self'`), which blocks `data:` images.
 */
export function qrSvgGeometry(text: string): QrSvgGeometry {
  const { modules } = QRCode.create(text, { errorCorrectionLevel: "M" });
  const { size, data } = modules;
  const parts: string[] = [];
  for (let row = 0; row < size; row += 1) {
    let col = 0;
    while (col < size) {
      if (!data[row * size + col]) {
        col += 1;
        continue;
      }
      // Merge horizontal runs of dark modules into one rectangle.
      const start = col;
      while (col < size && data[row * size + col]) col += 1;
      parts.push(`M${start} ${row}h${col - start}v1h${start - col}z`);
    }
  }
  return { size, path: parts.join("") };
}
