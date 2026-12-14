//! Copyright (C) 2026 Gaultier HUBERT
//! SPDX-License-Identifier: GPL-3.0-or-later

//! Single-use transfer URLs.
//!
//! - `POST /internal/transfers/upload` / `POST /internal/transfers/download` (MCP, internal token)
//!   mint a ticket for the authenticated AI identity.
//! - `PUT /api/v1/transfers/{token}` streams an upload into a staged input artifact.
//! - `GET /api/v1/transfers/{token}` streams an output artifact or command output.
//!
//! The token in the path is the only credential; it is consumed on first use.

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, post};
use axum::{Json, Router};
use serde::Deserialize;
use uuid::Uuid;

use crate::audit::append_audit;
use crate::command_artifacts;
use crate::error::{ApiError, ApiResult};
use crate::internal_auth::verify_internal_token;
use crate::state::AppState;
use crate::transfers::{self, DownloadSource};

#[derive(Deserialize)]
struct UploadTicketBody {
    filename: Option<String>,
    size_bytes: Option<u64>,
    sha256: Option<String>,
}

#[derive(Deserialize)]
struct DownloadTicketBody {
    command_id: Uuid,
    source: Option<String>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/internal/transfers/upload", post(create_upload_ticket))
        .route("/internal/transfers/download", post(create_download_ticket))
        // `any` so HEAD/OPTIONS probes are rejected explicitly instead of consuming a token
        // through axum's implicit GET→HEAD routing.
        .route(&format!("{}/{{token}}", transfers::TRANSFER_PATH_PREFIX), any(transfer))
}

async fn create_upload_ticket(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<UploadTicketBody>,
) -> ApiResult<(StatusCode, Json<transfers::UploadTicket>)> {
    let identity_id = verify_internal_token(&state, &headers).await?;
    let ticket = transfers::create_upload_ticket(
        &state.pool,
        &state.config,
        identity_id,
        body.filename.as_deref().unwrap_or("upload.bin"),
        body.size_bytes,
        body.sha256.as_deref(),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(ticket)))
}

async fn create_download_ticket(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<DownloadTicketBody>,
) -> ApiResult<(StatusCode, Json<transfers::DownloadTicket>)> {
    let identity_id = verify_internal_token(&state, &headers).await?;
    let source = DownloadSource::parse(body.source.as_deref())?;
    let ticket = transfers::create_download_ticket(
        &state.pool,
        &state.config,
        identity_id,
        body.command_id,
        source,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(ticket)))
}

async fn transfer(
    State(state): State<AppState>,
    method: Method,
    Path(token): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    match method {
        Method::PUT => upload(state, token, headers, body).await.map(IntoResponse::into_response),
        Method::GET => download(state, token).await,
        _ => Ok((
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, HeaderValue::from_static("GET, PUT"))],
        )
            .into_response()),
    }
}

fn declared_content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
}

async fn upload(
    state: AppState,
    token: String,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    let ticket = transfers::consume_transfer_token(&state.pool, &token, "upload").await?;
    drop(token);
    let artifact_id = ticket
        .artifact_id
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("upload ticket without artifact")))?;
    let max_bytes = ticket.max_bytes.max(0) as u64;

    // Fail fast on an honest Content-Length; the streaming limit below still guards
    // chunked bodies and lying clients.
    if let Some(length) = declared_content_length(&headers)
        && length > max_bytes
    {
        return Err(ApiError::PayloadTooLarge(format!(
            "upload exceeds max size of {max_bytes} bytes"
        )));
    }
    crate::content_policy::ensure_not_locked(&state.pool, ticket.ai_identity_id).await?;

    let staged =
        transfers::staged_upload_path(&state.config, ticket.ai_identity_id, artifact_id);
    let (size, sha256) = transfers::stream_body_to_file(body, &staged, max_bytes).await?;

    let reject = |message: String| async {
        let _ = tokio::fs::remove_file(&staged).await;
        Err::<(StatusCode, Json<serde_json::Value>), _>(ApiError::BadRequest(message))
    };
    if size == 0 {
        return reject("upload body must not be empty".into()).await;
    }
    if let Some(expected) = ticket.expected_size_bytes
        && size != expected.max(0) as u64
    {
        return reject(format!("size mismatch: expected {expected} bytes, received {size}")).await;
    }
    if let Some(expected) = ticket.expected_sha256.as_deref()
        && !crate::crypto::constant_time_eq_hex(&sha256, expected)
    {
        return reject("sha256 mismatch".into()).await;
    }

    let stored = command_artifacts::register_streamed_input_artifact(
        &state.pool,
        &state.config,
        ticket.ai_identity_id,
        artifact_id,
        &ticket.filename,
        &staged,
        size,
        &sha256,
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "artifact_id": stored.artifact_id,
            "sha256": stored.sha256,
            "size_bytes": stored.size_bytes,
            "original_name": stored.original_name,
        })),
    ))
}

async fn download(state: AppState, token: String) -> Result<Response, ApiError> {
    let ticket = transfers::consume_transfer_token(&state.pool, &token, "download").await?;
    drop(token);
    let command_id = ticket
        .command_id
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("download ticket without command")))?;
    let source = DownloadSource::parse(Some(&ticket.source))?;

    let (body, size, sha256) = match source {
        DownloadSource::Artifact => {
            let artifact_id = ticket.artifact_id.ok_or_else(|| {
                ApiError::Internal(anyhow::anyhow!("download ticket without artifact"))
            })?;
            let row: Option<(String, String, i64)> = sqlx::query_as(
                "SELECT a.storage_path, a.sha256, a.size_bytes
                 FROM command_artifacts a
                 JOIN command_queue q ON q.id = a.command_id
                 WHERE a.id = $1
                   AND a.command_id = $2
                   AND a.direction = 'output'
                   AND q.ai_identity_id = $3",
            )
            .bind(artifact_id)
            .bind(command_id)
            .bind(ticket.ai_identity_id)
            .fetch_optional(&state.pool)
            .await?;
            let (storage_path, sha256, size) = row.ok_or(ApiError::NotFound)?;
            let file = tokio::fs::File::open(&storage_path).await.map_err(|error| {
                ApiError::Internal(anyhow::anyhow!("open artifact for download: {error}"))
            })?;
            let stream = tokio_util::io::ReaderStream::with_capacity(file, 64 * 1024);
            (Body::from_stream(stream), size.max(0) as u64, sha256)
        }
        DownloadSource::Stdout | DownloadSource::Stderr => {
            let bytes = transfers::load_owned_command_output(
                &state.pool,
                ticket.ai_identity_id,
                command_id,
                source,
            )
            .await?;
            let sha256 = crate::crypto::sha256_hex(&bytes);
            let size = bytes.len() as u64;
            (transfers::bytes_body(bytes), size, sha256)
        }
    };

    append_audit(
        &state.pool,
        &ticket.ai_identity_id.to_string(),
        "artifact.download",
        &command_id.to_string(),
        "",
        &serde_json::json!({
            "command_id": command_id,
            "direction": "output",
            "source": source.as_str(),
            "transfer_id": ticket.id,
            "via": "url",
        }),
    )
    .await?;

    let content_type = match source {
        DownloadSource::Artifact => "application/octet-stream",
        DownloadSource::Stdout | DownloadSource::Stderr => "text/plain; charset=utf-8",
    };
    let mut response = Response::new(body);
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(size));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(value) = HeaderValue::from_str(&sha256) {
        headers.insert("x-sha256", value);
    }
    if let Ok(value) = HeaderValue::from_str(&transfers::content_disposition(&ticket.filename)) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    Ok(response)
}
