//! Copyright (C) 2026 Gaultier HUBERT
//! SPDX-License-Identifier: GPL-3.0-or-later

//! Short-lived, single-use transfer URLs for command artifacts.
//!
//! MCP clients ask for a URL (`create_upload_url`, `download_command_artifact` with
//! `mode: "url"`) and move the bytes with `curl` from their own shell, so file
//! content never enters the model context.
//!
//! Security properties:
//! - tokens carry 256 bits of randomness; only their SHA-256 is stored;
//! - each token is bound to one AI identity and one artifact (or command output),
//!   expires after `TRANSFER_URL_TTL_SECS` and is consumed atomically on first use;
//! - uploads are size-limited while streaming (never buffered in memory);
//! - tokens never appear in logs (see [`redact_transfer_path`]).

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use axum::body::{Body, Bytes};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as BASE64_URL, Engine as _};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use http_body_util::BodyExt;
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::crypto::sha256_hex;
use crate::error::{ApiError, ApiResult};
use crate::state::AppConfig;

pub const TRANSFER_PATH_PREFIX: &str = "/api/v1/transfers";
pub const TRANSFER_TOKEN_PREFIX: &str = "htx_";
/// 32 random bytes = 256 bits of entropy.
const TRANSFER_TOKEN_RANDOM_BYTES: usize = 32;
pub const DEFAULT_TRANSFER_URL_TTL_SECS: i64 = 600;
const MIN_TRANSFER_URL_TTL_SECS: i64 = 30;
const MAX_TRANSFER_URL_TTL_SECS: i64 = 3600;
/// Unused, unexpired tokens one identity may hold at once.
pub const MAX_OPEN_TRANSFER_TOKENS_PER_IDENTITY: i64 = 32;
const MAX_FILENAME_CHARS: usize = 255;
/// Commands that consume an uploaded input artifact.
pub const UPLOAD_CONSUMER_COMMANDS: &[&str] = &["file.push", "desktop.clipboard.set"];

pub fn parse_transfer_url_ttl_secs(raw: Option<&str>) -> i64 {
    raw.and_then(|value| value.trim().parse::<i64>().ok())
        .unwrap_or(DEFAULT_TRANSFER_URL_TTL_SECS)
        .clamp(MIN_TRANSFER_URL_TTL_SECS, MAX_TRANSFER_URL_TTL_SECS)
}

pub fn generate_transfer_token() -> String {
    let mut raw = [0u8; TRANSFER_TOKEN_RANDOM_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    format!("{TRANSFER_TOKEN_PREFIX}{}", BASE64_URL.encode(raw))
}

pub fn hash_transfer_token(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

/// Cheap syntactic check so malformed tokens are rejected without a DB round-trip.
pub fn is_well_formed_transfer_token(token: &str) -> bool {
    let Some(body) = token.strip_prefix(TRANSFER_TOKEN_PREFIX) else {
        return false;
    };
    body.len() == 43
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn transfer_path(token: &str) -> String {
    format!("{TRANSFER_PATH_PREFIX}/{token}")
}

/// Replace the bearer token in a transfer URL path so it never reaches logs.
pub fn redact_transfer_path(path: &str) -> Cow<'_, str> {
    match path.strip_prefix(TRANSFER_PATH_PREFIX) {
        Some(rest) if rest.starts_with('/') && rest.len() > 1 => {
            Cow::Owned(format!("{TRANSFER_PATH_PREFIX}/[redacted]"))
        }
        _ => Cow::Borrowed(path),
    }
}

/// Keep only a safe display/basename: no directories, control characters or quotes.
pub fn sanitize_filename(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .trim();
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && *c != '"')
        .take(MAX_FILENAME_CHARS)
        .collect();
    let cleaned = cleaned.trim().to_string();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "upload.bin".into()
    } else {
        cleaned
    }
}

pub fn normalize_sha256(raw: &str) -> ApiResult<String> {
    let value = raw.trim().to_ascii_lowercase();
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::BadRequest(
            "sha256 must be 64 hexadecimal characters".into(),
        ));
    }
    Ok(value)
}

/// `Content-Disposition` value with an ASCII-only fallback filename.
pub fn content_disposition(filename: &str) -> String {
    let ascii: String = sanitize_filename(filename)
        .chars()
        .map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '_' })
        .collect();
    format!("attachment; filename=\"{ascii}\"")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DownloadSource {
    Artifact,
    Stdout,
    Stderr,
}

impl DownloadSource {
    pub fn parse(raw: Option<&str>) -> ApiResult<Self> {
        match raw.map(str::trim).unwrap_or("artifact") {
            "artifact" | "" => Ok(DownloadSource::Artifact),
            "stdout" => Ok(DownloadSource::Stdout),
            "stderr" => Ok(DownloadSource::Stderr),
            other => Err(ApiError::BadRequest(format!(
                "unknown download source: {other} (expected artifact, stdout or stderr)"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            DownloadSource::Artifact => "artifact",
            DownloadSource::Stdout => "stdout",
            DownloadSource::Stderr => "stderr",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UploadTicket {
    pub artifact_id: Uuid,
    /// Path relative to the public origin, e.g. `/api/v1/transfers/htx_…`.
    pub upload_path: String,
    pub expires_at: DateTime<Utc>,
    pub max_bytes: u64,
    pub filename: String,
    pub method: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct DownloadTicket {
    pub command_id: Uuid,
    pub source: DownloadSource,
    pub download_path: String,
    pub expires_at: DateTime<Utc>,
    pub size_bytes: u64,
    pub sha256: String,
    pub filename: String,
}

/// Largest upload the identity may stage: the highest `max_file_bytes` among its capability
/// profiles that allow an upload consumer (`file.push` / `desktop.clipboard.set`), capped by
/// the server limit. Profiles that cannot consume uploads (e.g. the implicit bootstrap
/// profile) do not widen the limit. Fails when no profile allows a consumer command.
pub async fn identity_max_file_bytes(
    pool: &PgPool,
    config: &AppConfig,
    ai_identity_id: Uuid,
) -> ApiResult<u64> {
    let assignments =
        crate::authz::store::load_enabled_assignment_details(pool, ai_identity_id).await?;
    let profile_max = assignments
        .iter()
        .filter(|(_, detail)| {
            UPLOAD_CONSUMER_COMMANDS.iter().any(|command| {
                hecate_protocol::permissions::command_allowed(
                    &detail.capability_profile.allowed_commands,
                    command,
                )
            })
        })
        .map(|(_, detail)| u64::from(detail.capability_profile.max_file_bytes))
        .max()
        .ok_or_else(|| {
            ApiError::ForbiddenMessage(
                "upload URLs require file.push or desktop.clipboard.set in your capability profiles"
                    .into(),
            )
        })?;
    Ok(profile_max
        .min(config.command_artifact_max_bytes() as u64)
        .max(1))
}

async fn ensure_token_quota(pool: &PgPool, ai_identity_id: Uuid) -> ApiResult<()> {
    let open: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM transfer_tokens
         WHERE ai_identity_id = $1 AND used_at IS NULL AND expires_at > now()",
    )
    .bind(ai_identity_id)
    .fetch_one(pool)
    .await?;
    if open >= MAX_OPEN_TRANSFER_TOKENS_PER_IDENTITY {
        return Err(ApiError::TooManyRequests(format!(
            "too many open transfer URLs (max {MAX_OPEN_TRANSFER_TOKENS_PER_IDENTITY}); use or let them expire"
        )));
    }
    Ok(())
}

fn ticket_expiry(config: &AppConfig) -> DateTime<Utc> {
    Utc::now() + ChronoDuration::seconds(config.transfer_url_ttl_secs)
}

#[allow(clippy::too_many_arguments)]
async fn insert_token(
    pool: &PgPool,
    token: &str,
    ai_identity_id: Uuid,
    direction: &str,
    artifact_id: Option<Uuid>,
    command_id: Option<Uuid>,
    source: DownloadSource,
    filename: &str,
    max_bytes: u64,
    expected_size_bytes: Option<u64>,
    expected_sha256: Option<&str>,
    expires_at: DateTime<Utc>,
) -> ApiResult<Uuid> {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO transfer_tokens (
            id, token_hash, ai_identity_id, direction, artifact_id, command_id, source,
            filename, max_bytes, expected_size_bytes, expected_sha256, expires_at
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(id)
    .bind(hash_transfer_token(token))
    .bind(ai_identity_id)
    .bind(direction)
    .bind(artifact_id)
    .bind(command_id)
    .bind(source.as_str())
    .bind(filename)
    .bind(max_bytes as i64)
    .bind(expected_size_bytes.map(|v| v as i64))
    .bind(expected_sha256)
    .bind(expires_at)
    .execute(pool)
    .await?;
    Ok(id)
}

pub async fn create_upload_ticket(
    pool: &PgPool,
    config: &AppConfig,
    ai_identity_id: Uuid,
    filename: &str,
    size_bytes: Option<u64>,
    sha256: Option<&str>,
) -> ApiResult<UploadTicket> {
    crate::content_policy::ensure_not_locked(pool, ai_identity_id).await?;
    let limit = identity_max_file_bytes(pool, config, ai_identity_id).await?;
    ensure_token_quota(pool, ai_identity_id).await?;
    if let Some(size) = size_bytes {
        if size == 0 {
            return Err(ApiError::BadRequest("size_bytes must be greater than zero".into()));
        }
        if size > limit {
            return Err(ApiError::PayloadTooLarge(format!(
                "size_bytes {size} exceeds max_file_bytes {limit}"
            )));
        }
    }
    let expected_sha256 = sha256
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(normalize_sha256)
        .transpose()?;
    let filename = sanitize_filename(filename);
    let max_bytes = size_bytes.unwrap_or(limit);
    let artifact_id = Uuid::new_v4();
    let token = generate_transfer_token();
    let expires_at = ticket_expiry(config);
    let token_id = insert_token(
        pool,
        &token,
        ai_identity_id,
        "upload",
        Some(artifact_id),
        None,
        DownloadSource::Artifact,
        &filename,
        max_bytes,
        size_bytes,
        expected_sha256.as_deref(),
        expires_at,
    )
    .await?;

    crate::audit::append_audit(
        pool,
        &ai_identity_id.to_string(),
        "transfer.upload_url.create",
        &artifact_id.to_string(),
        "",
        &serde_json::json!({
            "transfer_id": token_id,
            "max_bytes": max_bytes,
            "expires_at": expires_at,
        }),
    )
    .await?;

    Ok(UploadTicket {
        artifact_id,
        upload_path: transfer_path(&token),
        expires_at,
        max_bytes,
        filename,
        method: "PUT",
    })
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct OutputArtifactMeta {
    id: Uuid,
    sha256: String,
    size_bytes: i64,
    original_name: String,
}

async fn load_owned_output_artifact(
    pool: &PgPool,
    ai_identity_id: Uuid,
    command_id: Uuid,
) -> ApiResult<OutputArtifactMeta> {
    sqlx::query_as(
        "SELECT a.id, a.sha256, a.size_bytes, a.original_name
         FROM command_artifacts a
         JOIN command_queue q ON q.id = a.command_id
         WHERE a.command_id = $1
           AND a.direction = 'output'
           AND a.expires_at > now()
           AND q.ai_identity_id = $2
           AND q.status = 'completed'",
    )
    .bind(command_id)
    .bind(ai_identity_id)
    .fetch_optional(pool)
    .await?
    .ok_or(ApiError::NotFound)
}

/// Stored stdout/stderr of a finished command owned by the identity.
pub async fn load_owned_command_output(
    pool: &PgPool,
    ai_identity_id: Uuid,
    command_id: Uuid,
    source: DownloadSource,
) -> ApiResult<Vec<u8>> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT r.stdout, r.stderr
         FROM command_results r
         JOIN command_queue q ON q.id = r.command_id
         WHERE r.command_id = $1
           AND q.ai_identity_id = $2
           AND q.status::text IN ('completed', 'failed', 'cancelled', 'expired')",
    )
    .bind(command_id)
    .bind(ai_identity_id)
    .fetch_optional(pool)
    .await?;
    let (stdout, stderr) = row.ok_or(ApiError::NotFound)?;
    Ok(match source {
        DownloadSource::Stdout => stdout.into_bytes(),
        DownloadSource::Stderr => stderr.into_bytes(),
        DownloadSource::Artifact => {
            return Err(ApiError::BadRequest("artifact is not a command output stream".into()))
        }
    })
}

pub async fn create_download_ticket(
    pool: &PgPool,
    config: &AppConfig,
    ai_identity_id: Uuid,
    command_id: Uuid,
    source: DownloadSource,
) -> ApiResult<DownloadTicket> {
    ensure_token_quota(pool, ai_identity_id).await?;
    let (artifact_id, size_bytes, sha256, filename) = match source {
        DownloadSource::Artifact => {
            let meta = load_owned_output_artifact(pool, ai_identity_id, command_id).await?;
            let filename = if meta.original_name.trim().is_empty() {
                format!("{command_id}.bin")
            } else {
                sanitize_filename(&meta.original_name)
            };
            (Some(meta.id), meta.size_bytes.max(0) as u64, meta.sha256, filename)
        }
        DownloadSource::Stdout | DownloadSource::Stderr => {
            let bytes =
                load_owned_command_output(pool, ai_identity_id, command_id, source).await?;
            (
                None,
                bytes.len() as u64,
                sha256_hex(&bytes),
                format!("{command_id}.{}.txt", source.as_str()),
            )
        }
    };

    let token = generate_transfer_token();
    let expires_at = ticket_expiry(config);
    let token_id = insert_token(
        pool,
        &token,
        ai_identity_id,
        "download",
        artifact_id,
        Some(command_id),
        source,
        &filename,
        size_bytes,
        Some(size_bytes),
        Some(&sha256),
        expires_at,
    )
    .await?;

    crate::audit::append_audit(
        pool,
        &ai_identity_id.to_string(),
        "transfer.download_url.create",
        &command_id.to_string(),
        "",
        &serde_json::json!({
            "transfer_id": token_id,
            "source": source.as_str(),
            "size_bytes": size_bytes,
            "expires_at": expires_at,
        }),
    )
    .await?;

    Ok(DownloadTicket {
        command_id,
        source,
        download_path: transfer_path(&token),
        expires_at,
        size_bytes,
        sha256,
        filename,
    })
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ConsumedTransfer {
    pub id: Uuid,
    pub ai_identity_id: Uuid,
    pub artifact_id: Option<Uuid>,
    pub command_id: Option<Uuid>,
    pub source: String,
    pub filename: String,
    pub max_bytes: i64,
    pub expected_size_bytes: Option<i64>,
    pub expected_sha256: Option<String>,
}

/// Atomically mark a token as used. Unknown, expired, used or foreign-direction tokens all
/// yield `NotFound` so callers cannot distinguish them.
pub async fn consume_transfer_token(
    pool: &PgPool,
    token: &str,
    direction: &str,
) -> ApiResult<ConsumedTransfer> {
    if !is_well_formed_transfer_token(token) {
        return Err(ApiError::NotFound);
    }
    sqlx::query_as(
        "UPDATE transfer_tokens t
         SET used_at = now()
         FROM ai_identities i
         WHERE t.token_hash = $1
           AND t.direction = $2
           AND t.used_at IS NULL
           AND t.expires_at > now()
           AND i.id = t.ai_identity_id
           AND i.active = true
           AND i.deleted_at IS NULL
         RETURNING t.id, t.ai_identity_id, t.artifact_id, t.command_id, t.source, t.filename,
                   t.max_bytes, t.expected_size_bytes, t.expected_sha256",
    )
    .bind(hash_transfer_token(token))
    .bind(direction)
    .fetch_optional(pool)
    .await?
    .ok_or(ApiError::NotFound)
}

pub async fn cleanup_expired_transfer_tokens(pool: &PgPool) -> ApiResult<u64> {
    let result = sqlx::query(
        "DELETE FROM transfer_tokens
         WHERE expires_at <= now() - interval '1 hour'
            OR (used_at IS NOT NULL AND used_at <= now() - interval '1 hour')",
    )
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

#[derive(Debug, thiserror::Error)]
pub enum StreamWriteError {
    #[error("upload exceeds {0} bytes")]
    TooLarge(u64),
    #[error("upload body error: {0}")]
    Body(String),
    #[error("artifact storage error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<StreamWriteError> for ApiError {
    fn from(error: StreamWriteError) -> Self {
        match error {
            StreamWriteError::TooLarge(limit) => {
                ApiError::PayloadTooLarge(format!("upload exceeds max size of {limit} bytes"))
            }
            StreamWriteError::Body(message) => ApiError::BadRequest(message),
            StreamWriteError::Io(error) => {
                ApiError::Internal(anyhow::anyhow!("artifact storage error: {error}"))
            }
        }
    }
}

/// Stream `body` into a new file at `path`, hashing on the fly and aborting as soon as more
/// than `max_bytes` arrive. Returns `(size, sha256_hex)`. The partial file is removed on error.
pub async fn stream_body_to_file(
    body: Body,
    path: &Path,
    max_bytes: u64,
) -> Result<(u64, String), StreamWriteError> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let result = write_stream(body, path, max_bytes).await;
    if result.is_err() {
        let _ = tokio::fs::remove_file(path).await;
    }
    result
}

async fn write_stream(
    mut body: Body,
    path: &Path,
    max_bytes: u64,
) -> Result<(u64, String), StreamWriteError> {
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .await?;
    let mut hasher = Sha256::new();
    let mut written: u64 = 0;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| StreamWriteError::Body(error.to_string()))?;
        let Ok(chunk) = frame.into_data() else {
            continue; // trailers
        };
        written = written.saturating_add(chunk.len() as u64);
        if written > max_bytes {
            return Err(StreamWriteError::TooLarge(max_bytes));
        }
        hasher.update(&chunk);
        file.write_all(&chunk).await?;
    }
    file.flush().await?;
    file.sync_all().await?;
    Ok((written, hex::encode(hasher.finalize())))
}

pub fn staged_upload_path(config: &AppConfig, ai_identity_id: Uuid, artifact_id: Uuid) -> PathBuf {
    config
        .command_artifacts_dir
        .join(ai_identity_id.to_string())
        .join(format!("{artifact_id}.part"))
}

/// Bytes body for small in-memory payloads (command stdout/stderr).
pub fn bytes_body(bytes: Vec<u8>) -> Body {
    Body::from(Bytes::from(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_prefixed_unique_and_carry_256_bits() {
        let a = generate_transfer_token();
        let b = generate_transfer_token();
        assert_ne!(a, b);
        assert!(a.starts_with(TRANSFER_TOKEN_PREFIX));
        let raw = BASE64_URL
            .decode(a.trim_start_matches(TRANSFER_TOKEN_PREFIX))
            .unwrap();
        assert_eq!(raw.len() * 8, 256);
        assert!(is_well_formed_transfer_token(&a));
    }

    #[test]
    fn malformed_tokens_are_rejected() {
        assert!(!is_well_formed_transfer_token(""));
        assert!(!is_well_formed_transfer_token("htx_short"));
        assert!(!is_well_formed_transfer_token(&format!("abc_{}", "a".repeat(43))));
        assert!(!is_well_formed_transfer_token(&format!("htx_{}", "a/".repeat(21))));
    }

    #[test]
    fn token_hash_is_stable_and_not_the_token() {
        let token = generate_transfer_token();
        assert_eq!(hash_transfer_token(&token), hash_transfer_token(&token));
        assert_ne!(hash_transfer_token(&token), token);
        assert_eq!(hash_transfer_token(&token).len(), 64);
    }

    #[test]
    fn transfer_paths_are_redacted() {
        let token = generate_transfer_token();
        let path = transfer_path(&token);
        let redacted = redact_transfer_path(&path);
        assert!(!redacted.contains(&token));
        assert_eq!(redacted, "/api/v1/transfers/[redacted]");
        assert_eq!(redact_transfer_path("/api/v1/agent/pull"), "/api/v1/agent/pull");
        assert_eq!(redact_transfer_path("/api/v1/transfers"), "/api/v1/transfers");
    }

    #[test]
    fn filenames_are_sanitized() {
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename("C:\\Users\\x\\app.conf"), "app.conf");
        assert_eq!(sanitize_filename("a\"b\nc.txt"), "abc.txt");
        assert_eq!(sanitize_filename(""), "upload.bin");
        assert_eq!(sanitize_filename(".."), "upload.bin");
        assert_eq!(sanitize_filename(&"x".repeat(400)).len(), MAX_FILENAME_CHARS);
        assert_eq!(content_disposition("rapport été.pdf"), "attachment; filename=\"rapport _t_.pdf\"");
    }

    #[test]
    fn sha256_is_normalized() {
        let upper = "A".repeat(64);
        assert_eq!(normalize_sha256(&upper).unwrap(), "a".repeat(64));
        assert!(normalize_sha256("abc").is_err());
        assert!(normalize_sha256(&"g".repeat(64)).is_err());
    }

    #[test]
    fn ttl_is_clamped() {
        assert_eq!(parse_transfer_url_ttl_secs(None), DEFAULT_TRANSFER_URL_TTL_SECS);
        assert_eq!(parse_transfer_url_ttl_secs(Some("5")), MIN_TRANSFER_URL_TTL_SECS);
        assert_eq!(parse_transfer_url_ttl_secs(Some("999999")), MAX_TRANSFER_URL_TTL_SECS);
        assert_eq!(parse_transfer_url_ttl_secs(Some("120")), 120);
        assert_eq!(parse_transfer_url_ttl_secs(Some("nope")), DEFAULT_TRANSFER_URL_TTL_SECS);
    }

    #[test]
    fn download_source_parses() {
        assert_eq!(DownloadSource::parse(None).unwrap(), DownloadSource::Artifact);
        assert_eq!(DownloadSource::parse(Some("stdout")).unwrap(), DownloadSource::Stdout);
        assert_eq!(DownloadSource::parse(Some("stderr")).unwrap(), DownloadSource::Stderr);
        assert!(DownloadSource::parse(Some("env")).is_err());
    }

    /// Body streamed in small chunks (exercises the multi-frame path).
    fn chunked_body(data: &'static [u8], chunk: usize) -> Body {
        Body::from_stream(tokio_util::io::ReaderStream::with_capacity(data, chunk))
    }

    fn temp_artifact_path(name: &str) -> PathBuf {
        std::env::temp_dir()
            .join(format!("hecate-transfer-test-{}", Uuid::new_v4()))
            .join(name)
    }

    #[tokio::test]
    async fn streaming_write_hashes_and_counts() {
        let path = temp_artifact_path("ok.part");
        let (size, sha) =
            stream_body_to_file(chunked_body(b"hello world", 4), &path, 64)
                .await
                .unwrap();
        assert_eq!(size, 11);
        assert_eq!(sha, sha256_hex(b"hello world"));
        assert_eq!(tokio::fs::read(&path).await.unwrap(), b"hello world");
        let _ = tokio::fs::remove_dir_all(path.parent().unwrap()).await;
    }

    #[tokio::test]
    async fn streaming_write_aborts_over_limit_and_removes_partial_file() {
        let path = temp_artifact_path("big.part");
        let error = stream_body_to_file(
            chunked_body(b"01234567890123456789overflow", 10),
            &path,
            15,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, StreamWriteError::TooLarge(15)));
        assert!(!path.exists());
        let _ = tokio::fs::remove_dir_all(path.parent().unwrap()).await;
    }

    #[tokio::test]
    async fn streaming_write_refuses_to_overwrite() {
        let path = temp_artifact_path("dup.part");
        stream_body_to_file(chunked_body(b"a", 1), &path, 8).await.unwrap();
        let error = stream_body_to_file(chunked_body(b"b", 1), &path, 8)
            .await
            .unwrap_err();
        assert!(matches!(error, StreamWriteError::Io(_)));
        let _ = tokio::fs::remove_dir_all(path.parent().unwrap()).await;
    }
}
