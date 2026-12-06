-- Copyright (C) 2026 Gaultier HUBERT
-- SPDX-License-Identifier: GPL-3.0-or-later

-- Agent-facing base URL of each Propylaea proxy, used by the UI to build
-- enrollment commands and QR codes.
--   public_url:          reported by the proxy (PUBLIC_URL) at enroll/heartbeat
--   public_url_override: set by an administrator; takes precedence when present
ALTER TABLE proxies ADD COLUMN IF NOT EXISTS public_url TEXT;
ALTER TABLE proxies ADD COLUMN IF NOT EXISTS public_url_override TEXT;
