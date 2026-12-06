// Copyright (C) 2026 Gaultier HUBERT
// SPDX-License-Identifier: GPL-3.0-or-later

import { useMemo } from "react";
import { enrollmentLink } from "../utils/enrollmentLink.js";
import { qrSvgGeometry, type QrSvgGeometry } from "../utils/qrSvg.js";

const QUIET_ZONE = 2;

/**
 * QR code scanned by the Android lampad app to enroll without typing the token.
 * Drawn as inline SVG: the server CSP (`default-src 'self'`) blocks `data:` images.
 */
export function EnrollmentQrCode({ serverUrl, token }: { serverUrl: string; token: string }) {
  const link = enrollmentLink(serverUrl, token);
  const geometry = useMemo<QrSvgGeometry | Error>(() => {
    try {
      return qrSvgGeometry(link);
    } catch (error) {
      return error instanceof Error ? error : new Error("Failed to render QR code.");
    }
  }, [link]);

  if (geometry instanceof Error) {
    return <p className="muted">QR code unavailable: {geometry.message}</p>;
  }
  const extent = geometry.size + QUIET_ZONE * 2;
  return (
    <figure className="enrollment-qr">
      <svg
        role="img"
        aria-label="Enrollment QR code for the Android lampad app"
        viewBox={`${-QUIET_ZONE} ${-QUIET_ZONE} ${extent} ${extent}`}
        width={220}
        height={220}
        shapeRendering="crispEdges"
      >
        <rect x={-QUIET_ZONE} y={-QUIET_ZONE} width={extent} height={extent} fill="#ffffff" />
        <path d={geometry.path} fill="#000000" />
      </svg>
      <figcaption className="muted">
        Android: open Hecate Lampad → <strong>Scan QR code</strong> (or scan with the camera app).
        The code contains the one-time token.
      </figcaption>
    </figure>
  );
}
