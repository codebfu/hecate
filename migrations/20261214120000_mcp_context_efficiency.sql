-- Copyright (C) 2026 Gaultier HUBERT
-- SPDX-License-Identifier: GPL-3.0-or-later

-- MCP context efficiency (1.4.0)
--   tool_exposure:   'full' lists every MCP tool; 'core' lists only core tools plus
--                    the search_tools / describe_tool / call_tool meta-tools.
--   transfer_tokens: short-lived, single-use URLs that move artifact bytes over
--                    plain HTTPS (curl) instead of through the model context.
--                    Only the SHA-256 of the token is stored.

ALTER TABLE ai_identities
    ADD COLUMN IF NOT EXISTS tool_exposure TEXT NOT NULL DEFAULT 'full';

ALTER TABLE ai_identities
    DROP CONSTRAINT IF EXISTS ai_identities_tool_exposure_check;
ALTER TABLE ai_identities
    ADD CONSTRAINT ai_identities_tool_exposure_check
    CHECK (tool_exposure IN ('full', 'core'));

CREATE TABLE IF NOT EXISTS transfer_tokens (
    id UUID PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    ai_identity_id UUID NOT NULL REFERENCES ai_identities(id) ON DELETE CASCADE,
    direction TEXT NOT NULL CHECK (direction IN ('upload', 'download')),
    -- upload: pre-allocated input artifact id; download: output artifact id (source = 'artifact')
    artifact_id UUID,
    command_id UUID REFERENCES command_queue(id) ON DELETE CASCADE,
    source TEXT NOT NULL DEFAULT 'artifact' CHECK (source IN ('artifact', 'stdout', 'stderr')),
    filename TEXT NOT NULL DEFAULT '',
    max_bytes BIGINT NOT NULL,
    expected_size_bytes BIGINT,
    expected_sha256 TEXT,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS transfer_tokens_expires_at_idx ON transfer_tokens (expires_at);
CREATE INDEX IF NOT EXISTS transfer_tokens_identity_idx ON transfer_tokens (ai_identity_id);
