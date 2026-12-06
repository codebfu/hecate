// Copyright (C) 2026 Gaultier HUBERT
// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useState } from "react";
import QRCode from "qrcode";
import { enrollmentLink } from "../utils/enrollmentLink.js";

/** QR code scanned by the Android lampad app to enroll without typing the token. */
export function EnrollmentQrCode({ serverUrl, token }: { serverUrl: string; token: string }) {
  const link = enrollmentLink(serverUrl, token);
  const [svg, setSvg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    QRCode.toString(link, { type: "svg", errorCorrectionLevel: "M", margin: 2 })
      .then((markup) => {
        if (!cancelled) {
          setSvg(markup);
          setError(null);
        }
      })
      .catch((reason: unknown) => {
        if (!cancelled) {
          setError(reason instanceof Error ? reason.message : "Failed to render QR code.");
        }
      });
    return () => {
      cancelled = true;
    };
  }, [link]);

  if (error) {
    return <p className="muted">QR code unavailable: {error}</p>;
  }
  if (!svg) {
    return null;
  }
  return (
    <figure className="enrollment-qr">
      <img
        src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`}
        alt="Enrollment QR code for the Android lampad app"
        width={220}
        height={220}
      />
      <figcaption className="muted">
        Android: open Hecate Lampad → <strong>Scan QR code</strong> (or scan with the camera app).
        The code contains the one-time token.
      </figcaption>
    </figure>
  );
}
