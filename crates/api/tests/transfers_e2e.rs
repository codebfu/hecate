//! Copyright (C) 2026 Gaultier HUBERT
//! SPDX-License-Identifier: GPL-3.0-or-later

//! End-to-end tests for single-use transfer URLs, `tool_exposure`, and the legacy
//! inline artifact flows (require a running API + PostgreSQL).
//!
//! Fixtures (identity, API key, grants, machine, commands) are provisioned directly in
//! the database, then every assertion goes through the HTTP API.
//!
//! Run:
//! `E2E=1 DATABASE_URL=postgres://… HECATE_BASE_URL=http://127.0.0.1:8080 E2E_ARTIFACTS_DIR=<api COMMAND_ARTIFACTS_DIR> cargo test -p hecate-api --test transfers_e2e -- --ignored --test-threads=1`
//!
//! Optional: `E2E_INTERNAL_TOKEN` / `E2E_API_KEY_PEPPER` (default to the development values).

use std::path::PathBuf;

use hecate_api::crypto::{hmac_sha256_hex, sha256_hex};
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const IGNORE_REASON: &str = "requires running Hecate API + PostgreSQL (E2E=1)";

fn e2e_enabled() -> bool {
    std::env::var("E2E").ok().as_deref() == Some("1")
}

fn base_url() -> String {
    std::env::var("HECATE_BASE_URL").unwrap_or_else(|_| "http://localhost:8080".into())
}

fn internal_token() -> String {
    std::env::var("E2E_INTERNAL_TOKEN")
        .unwrap_or_else(|_| hecate_api::state::DEV_INTERNAL_TOKEN.into())
}

fn api_key_pepper() -> String {
    std::env::var("E2E_API_KEY_PEPPER")
        .unwrap_or_else(|_| hecate_api::state::DEV_API_KEY_PEPPER.into())
}

fn artifacts_dir() -> PathBuf {
    PathBuf::from(std::env::var("E2E_ARTIFACTS_DIR").expect("E2E_ARTIFACTS_DIR"))
}

async fn pool() -> PgPool {
    PgPool::connect(&std::env::var("DATABASE_URL").expect("DATABASE_URL"))
        .await
        .expect("connect database")
}

async fn queued_commands(pool: &PgPool, identity_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM command_queue WHERE ai_identity_id = $1 AND command_name = 'file.push'")
        .bind(identity_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

struct Fixture {
    identity_id: Uuid,
    api_key: String,
    machine_id: Uuid,
}

/// Identity + API key + one grant (machine scope, given commands, /tmp cwd) + machine.
async fn provision(pool: &PgPool, allowed_commands: &[&str], max_file_bytes: i32) -> Fixture {
    // Command definitions normally come from the installed agent feature.
    sqlx::query(
        "INSERT INTO command_definitions (name, description, risk_level)
         VALUES ('file.push', 'e2e', 'high'), ('file.pull', 'e2e', 'high'), ('system.info', 'e2e', 'low')
         ON CONFLICT (name) DO NOTHING",
    )
    .execute(pool)
    .await
    .expect("command definitions");
    let suffix = Uuid::new_v4().simple().to_string();
    let machine_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO machines (id, hostname, os, arch, tags, status, last_seen_at)
         VALUES ($1, $2, 'linux', 'x86_64', ARRAY['os:linux'], 'online', now())",
    )
    .bind(machine_id)
    .bind(format!("e2e-{suffix}"))
    .execute(pool)
    .await
    .expect("machine");

    let identity_id = Uuid::new_v4();
    sqlx::query("INSERT INTO ai_identities (id, name, description, active) VALUES ($1, $2, '', true)")
        .bind(identity_id)
        .bind(format!("e2e-transfers-{suffix}"))
        .execute(pool)
        .await
        .expect("identity");

    let api_key = format!("hecate_e2e_{suffix}");
    sqlx::query(
        "INSERT INTO ai_api_keys (id, ai_identity_id, key_hmac, prefix) VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4())
    .bind(identity_id)
    .bind(hmac_sha256_hex(&api_key_pepper(), &api_key))
    .bind(&api_key[..12])
    .execute(pool)
    .await
    .expect("api key");

    let scope_id: Uuid = sqlx::query_scalar(
        "INSERT INTO fleet_scopes (name) VALUES ($1) RETURNING id",
    )
    .bind(format!("e2e-scope-{suffix}"))
    .fetch_one(pool)
    .await
    .expect("scope");
    sqlx::query("INSERT INTO fleet_scope_machines (fleet_scope_id, machine_id) VALUES ($1, $2)")
        .bind(scope_id)
        .bind(machine_id)
        .execute(pool)
        .await
        .expect("scope machine");
    let commands: Vec<String> = allowed_commands.iter().map(|c| c.to_string()).collect();
    let profile_id: Uuid = sqlx::query_scalar(
        "INSERT INTO capability_profiles (name, allowed_commands, shell_policy, max_file_bytes)
         VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(format!("e2e-profile-{suffix}"))
    .bind(&commands)
    .bind(json!({ "allowed_binaries": [], "allowed_cwd": ["/tmp"], "allowed_env": [] }))
    .bind(max_file_bytes)
    .fetch_one(pool)
    .await
    .expect("profile");
    let grant_id: Uuid = sqlx::query_scalar(
        "INSERT INTO access_grants (name, fleet_scope_id, capability_profile_id)
         VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(format!("e2e-grant-{suffix}"))
    .bind(scope_id)
    .bind(profile_id)
    .fetch_one(pool)
    .await
    .expect("grant");
    sqlx::query(
        "INSERT INTO ai_grant_assignments (ai_identity_id, access_grant_id, requires_approval_for_shell)
         VALUES ($1, $2, false)",
    )
    .bind(identity_id)
    .bind(grant_id)
    .execute(pool)
    .await
    .expect("assignment");

    Fixture {
        identity_id,
        api_key,
        machine_id,
    }
}

fn internal(client: &Client, method: reqwest::Method, path: &str, fixture: &Fixture) -> reqwest::RequestBuilder {
    client
        .request(method, format!("{}{path}", base_url()))
        .header("x-internal-token", internal_token())
        .header("x-ai-api-key", &fixture.api_key)
}

/// Assert a status and print the body when it does not match.
async fn expect_status(response: reqwest::Response, expected: StatusCode) -> String {
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    assert_eq!(status, expected, "unexpected status, body: {body}");
    body
}

async fn create_upload_url(client: &Client, fixture: &Fixture, body: Value) -> reqwest::Response {
    internal(client, reqwest::Method::POST, "/internal/transfers/upload", fixture)
        .json(&body)
        .send()
        .await
        .expect("create upload url")
}

async fn upload_ticket(client: &Client, fixture: &Fixture, body: Value) -> Value {
    let response = create_upload_url(client, fixture, body).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    response.json().await.expect("ticket json")
}

async fn put(client: &Client, path: &str, body: impl Into<reqwest::Body>) -> reqwest::Response {
    client
        .put(format!("{}{path}", base_url()))
        .body(body)
        .send()
        .await
        .expect("put")
}

async fn enqueue_file_push(client: &Client, fixture: &Fixture, artifact_id: &str, sha256: &str) -> reqwest::Response {
    internal(client, reqwest::Method::POST, "/internal/commands", fixture)
        .json(&json!({
            "machine_id": fixture.machine_id,
            "command_name": "file.push",
            "params": { "dest_path": "/tmp/e2e/app.conf", "artifact_id": artifact_id, "sha256": sha256 },
        }))
        .send()
        .await
        .expect("enqueue file.push")
}

/// Completed command owned by the identity, with stdout and an output artifact on disk.
async fn completed_command_with_artifact(pool: &PgPool, fixture: &Fixture, bytes: &[u8]) -> Uuid {
    let command_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO command_queue (id, machine_id, ai_identity_id, command_name, params, status)
         VALUES ($1, $2, $3, 'file.pull', '{}', 'completed'::command_status)",
    )
    .bind(command_id)
    .bind(fixture.machine_id)
    .bind(fixture.identity_id)
    .execute(pool)
    .await
    .expect("command");
    sqlx::query(
        "INSERT INTO command_results (command_id, stdout, stderr, exit_code, truncated)
         VALUES ($1, 'line one\nline two\n', 'warning\n', 0, false)",
    )
    .bind(command_id)
    .execute(pool)
    .await
    .expect("result");
    let path = artifacts_dir().join(format!("e2e-{command_id}.bin"));
    std::fs::create_dir_all(path.parent().unwrap()).expect("artifacts dir");
    std::fs::write(&path, bytes).expect("artifact file");
    sqlx::query(
        "INSERT INTO command_artifacts
         (id, command_id, ai_identity_id, direction, storage_path, sha256, size_bytes, original_name, expires_at)
         VALUES ($1, $2, $3, 'output', $4, $5, $6, 'report.bin', now() + interval '1 hour')",
    )
    .bind(Uuid::new_v4())
    .bind(command_id)
    .bind(fixture.identity_id)
    .bind(path.to_string_lossy().to_string())
    .bind(sha256_hex(bytes))
    .bind(bytes.len() as i64)
    .execute(pool)
    .await
    .expect("artifact row");
    command_id
}

#[tokio::test]
#[ignore = "requires running Hecate API + PostgreSQL (E2E=1)"]
async fn upload_url_is_single_use_and_feeds_file_push() {
    if !e2e_enabled() {
        eprintln!("skip: {IGNORE_REASON}");
        return;
    }
    let pool = pool().await;
    let fixture = provision(&pool, &["file.push"], 4096).await;
    let client = Client::new();
    let content = b"listen 8080\nworkers 4\n".to_vec();
    let sha = sha256_hex(&content);

    let ticket = upload_ticket(
        &client,
        &fixture,
        json!({ "filename": "../../app.conf", "size_bytes": content.len(), "sha256": sha.to_uppercase() }),
    )
    .await;
    let path = ticket["upload_path"].as_str().unwrap().to_string();
    assert!(path.starts_with("/api/v1/transfers/htx_"));
    assert_eq!(ticket["filename"], "app.conf");
    assert_eq!(ticket["max_bytes"], content.len());

    // The stored hash, never the token, is in the database.
    let token = path.rsplit('/').next().unwrap();
    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM transfer_tokens WHERE token_hash = $1")
        .bind(sha256_hex(token.as_bytes()))
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, 1);
    let leaked: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM transfer_tokens WHERE token_hash = $1")
        .bind(token)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(leaked, 0);

    // file.push cannot use the artifact before the bytes arrive.
    let early = enqueue_file_push(&client, &fixture, ticket["artifact_id"].as_str().unwrap(), &sha).await;
    let early = expect_status(early, StatusCode::BAD_REQUEST).await;
    assert!(early.contains("artifact not found"), "{early}");
    // A rejected link rolls the queue insert back: no orphan file.push command.
    assert_eq!(queued_commands(&pool, fixture.identity_id).await, 0);

    let uploaded = put(&client, &path, content.clone()).await;
    assert_eq!(uploaded.status(), StatusCode::CREATED);
    let uploaded: Value = uploaded.json().await.unwrap();
    assert_eq!(uploaded["artifact_id"], ticket["artifact_id"]);
    assert_eq!(uploaded["sha256"], sha);
    assert_eq!(uploaded["size_bytes"], content.len());

    // Single use.
    let replay = put(&client, &path, content.clone()).await;
    assert_eq!(replay.status(), StatusCode::NOT_FOUND);

    // 24 h artifact expiry, like inline uploads.
    let hours: f64 = sqlx::query_scalar(
        "SELECT (EXTRACT(EPOCH FROM (expires_at - created_at)) / 3600)::float8 FROM command_artifacts WHERE id = $1",
    )
    .bind(Uuid::parse_str(ticket["artifact_id"].as_str().unwrap()).unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!((hours - 24.0).abs() < 0.1, "expiry {hours}h");

    // A sha256 mismatch is rejected atomically: no command, artifact still unlinked.
    let mismatch =
        enqueue_file_push(&client, &fixture, ticket["artifact_id"].as_str().unwrap(), &"0".repeat(64)).await;
    let mismatch = expect_status(mismatch, StatusCode::BAD_REQUEST).await;
    assert!(mismatch.contains("sha256 mismatch"), "{mismatch}");
    assert_eq!(queued_commands(&pool, fixture.identity_id).await, 0);

    // file.push goes through execute_command and its approval policy as before.
    let enqueued = enqueue_file_push(&client, &fixture, ticket["artifact_id"].as_str().unwrap(), &sha).await;
    let enqueued: Value =
        serde_json::from_str(&expect_status(enqueued, StatusCode::ACCEPTED).await).unwrap();
    let command_id = Uuid::parse_str(enqueued["command_id"].as_str().unwrap()).unwrap();
    assert!(matches!(
        enqueued["status"].as_str(),
        Some("queued") | Some("pending_approval")
    ));

    assert_eq!(queued_commands(&pool, fixture.identity_id).await, 1);

    // The artifact feeds a single command; a second enqueue leaves nothing behind.
    let reused = enqueue_file_push(&client, &fixture, ticket["artifact_id"].as_str().unwrap(), &sha).await;
    let reused = expect_status(reused, StatusCode::BAD_REQUEST).await;
    assert!(reused.contains("already linked"), "{reused}");
    assert_eq!(queued_commands(&pool, fixture.identity_id).await, 1);

    // The agent receives exactly the uploaded bytes once the command is dispatched.
    sqlx::query("UPDATE command_queue SET status = 'dispatched' WHERE id = $1")
        .bind(command_id)
        .execute(&pool)
        .await
        .unwrap();
    let (row, bytes) =
        hecate_api::command_artifacts::load_agent_input_artifact(&pool, command_id, fixture.machine_id)
            .await
            .expect("agent artifact");
    assert_eq!(bytes, content);
    assert_eq!(row.sha256, sha);
}

#[tokio::test]
#[ignore = "requires running Hecate API + PostgreSQL (E2E=1)"]
async fn upload_url_enforces_sha256_and_size() {
    if !e2e_enabled() {
        return;
    }
    let pool = pool().await;
    let fixture = provision(&pool, &["file.push"], 4096).await;
    let client = Client::new();

    // sha256 mismatch: rejected, nothing stored, file.push refuses the artifact.
    let ticket = upload_ticket(&client, &fixture, json!({ "filename": "a.txt", "sha256": "0".repeat(64) })).await;
    let response = put(&client, ticket["upload_path"].as_str().unwrap(), b"hello".to_vec()).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(response.text().await.unwrap().contains("sha256 mismatch"));
    let artifact_id = Uuid::parse_str(ticket["artifact_id"].as_str().unwrap()).unwrap();
    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM command_artifacts WHERE id = $1")
        .bind(artifact_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, 0);
    let staged = artifacts_dir()
        .join(fixture.identity_id.to_string())
        .join(format!("{artifact_id}.part"));
    assert!(!staged.exists(), "staged upload must be removed");

    // Declared size mismatch.
    let ticket = upload_ticket(&client, &fixture, json!({ "filename": "a.txt", "size_bytes": 10 })).await;
    let response = put(&client, ticket["upload_path"].as_str().unwrap(), b"short".to_vec()).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Declared size above max_file_bytes is refused when minting the URL.
    let response = create_upload_url(&client, &fixture, json!({ "filename": "big", "size_bytes": 4097 })).await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Honest Content-Length above the limit: refused up front.
    let ticket = upload_ticket(&client, &fixture, json!({ "filename": "big" })).await;
    assert_eq!(ticket["max_bytes"], 4096);
    let response = put(&client, ticket["upload_path"].as_str().unwrap(), vec![b'x'; 5000]).await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Chunked body (no Content-Length) above the limit: aborted while streaming.
    let ticket = upload_ticket(&client, &fixture, json!({ "filename": "big" })).await;
    let data: &'static [u8] = Box::leak(vec![b'y'; 64 * 1024].into_boxed_slice());
    let stream = tokio_util::io::ReaderStream::with_capacity(data, 1024);
    let response = put(&client, ticket["upload_path"].as_str().unwrap(), reqwest::Body::wrap_stream(stream)).await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let artifact_id = ticket["artifact_id"].as_str().unwrap();
    let staged = artifacts_dir()
        .join(fixture.identity_id.to_string())
        .join(format!("{artifact_id}.part"));
    assert!(!staged.exists(), "partial upload must be removed");

    // Empty body.
    let ticket = upload_ticket(&client, &fixture, json!({ "filename": "empty" })).await;
    let response = put(&client, ticket["upload_path"].as_str().unwrap(), Vec::<u8>::new()).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[ignore = "requires running Hecate API + PostgreSQL (E2E=1)"]
async fn transfer_urls_expire_and_are_bound_to_an_active_identity() {
    if !e2e_enabled() {
        return;
    }
    let pool = pool().await;
    let fixture = provision(&pool, &["file.push"], 4096).await;
    let client = Client::new();

    let ticket = upload_ticket(&client, &fixture, json!({ "filename": "a.txt" })).await;
    let path = ticket["upload_path"].as_str().unwrap();
    let token = path.rsplit('/').next().unwrap();
    sqlx::query("UPDATE transfer_tokens SET expires_at = now() - interval '1 second' WHERE token_hash = $1")
        .bind(sha256_hex(token.as_bytes()))
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(put(&client, path, b"late".to_vec()).await.status(), StatusCode::NOT_FOUND);

    // Default TTL is about 10 minutes.
    let ticket = upload_ticket(&client, &fixture, json!({ "filename": "a.txt" })).await;
    let ttl: f64 = sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM (expires_at - created_at))::float8 FROM transfer_tokens WHERE artifact_id = $1",
    )
    .bind(Uuid::parse_str(ticket["artifact_id"].as_str().unwrap()).unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!((590.0..=610.0).contains(&ttl), "ttl {ttl}s");

    // Disabling the identity invalidates its outstanding URLs.
    sqlx::query("UPDATE ai_identities SET active = false WHERE id = $1")
        .bind(fixture.identity_id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        put(&client, ticket["upload_path"].as_str().unwrap(), b"x".to_vec()).await.status(),
        StatusCode::NOT_FOUND
    );

    // Malformed and unknown tokens look the same.
    assert_eq!(put(&client, "/api/v1/transfers/nope", b"x".to_vec()).await.status(), StatusCode::NOT_FOUND);
    let unknown = format!("/api/v1/transfers/htx_{}", "A".repeat(43));
    assert_eq!(put(&client, &unknown, b"x".to_vec()).await.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires running Hecate API + PostgreSQL (E2E=1)"]
async fn upload_urls_require_an_upload_consumer_command() {
    if !e2e_enabled() {
        return;
    }
    let pool = pool().await;
    let fixture = provision(&pool, &["system.info"], 4096).await;
    let client = Client::new();
    let response = create_upload_url(&client, &fixture, json!({ "filename": "a.txt" })).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
#[ignore = "requires running Hecate API + PostgreSQL (E2E=1)"]
async fn download_urls_are_single_use_and_stream_artifacts_and_output() {
    if !e2e_enabled() {
        return;
    }
    let pool = pool().await;
    let fixture = provision(&pool, &["file.pull"], 4096).await;
    let other = provision(&pool, &["file.pull"], 4096).await;
    let client = Client::new();
    let bytes: Vec<u8> = (0..=255u8).cycle().take(200_000).collect();
    let command_id = completed_command_with_artifact(&pool, &fixture, &bytes).await;

    // Another identity cannot mint a URL for this command.
    let response = internal(&client, reqwest::Method::POST, "/internal/transfers/download", &other)
        .json(&json!({ "command_id": command_id }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let ticket: Value = internal(&client, reqwest::Method::POST, "/internal/transfers/download", &fixture)
        .json(&json!({ "command_id": command_id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ticket["size_bytes"], bytes.len());
    assert_eq!(ticket["sha256"], sha256_hex(&bytes));
    let url = format!("{}{}", base_url(), ticket["download_path"].as_str().unwrap());

    // HEAD probes do not consume the token.
    let head = client.head(&url).send().await.unwrap();
    assert_eq!(head.status(), StatusCode::METHOD_NOT_ALLOWED);

    let response = client.get(&url).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["x-sha256"], sha256_hex(&bytes).as_str());
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.bytes().await.unwrap().as_ref(), bytes.as_slice());
    assert_eq!(client.get(&url).send().await.unwrap().status(), StatusCode::NOT_FOUND);

    // Full stdout of the command.
    let ticket: Value = internal(&client, reqwest::Method::POST, "/internal/transfers/download", &fixture)
        .json(&json!({ "command_id": command_id, "source": "stdout" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let text = client
        .get(format!("{}{}", base_url(), ticket["download_path"].as_str().unwrap()))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(text, "line one\nline two\n");

    // Expired download URL.
    let ticket: Value = internal(&client, reqwest::Method::POST, "/internal/transfers/download", &fixture)
        .json(&json!({ "command_id": command_id, "source": "stderr" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let path = ticket["download_path"].as_str().unwrap();
    sqlx::query("UPDATE transfer_tokens SET expires_at = now() - interval '1 second' WHERE token_hash = $1")
        .bind(sha256_hex(path.rsplit('/').next().unwrap().as_bytes()))
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        client.get(format!("{}{path}", base_url())).send().await.unwrap().status(),
        StatusCode::NOT_FOUND
    );

    // Audit records the URL downloads (artifact + stdout), and never the token.
    let downloads: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_events WHERE action = 'artifact.download' AND target = $1",
    )
    .bind(command_id.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(downloads, 2);
    let leaked: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_events WHERE target LIKE '%htx_%' OR actor LIKE '%htx_%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(leaked, 0);
}

#[tokio::test]
#[ignore = "requires running Hecate API + PostgreSQL (E2E=1)"]
async fn legacy_inline_flows_still_work() {
    if !e2e_enabled() {
        return;
    }
    let pool = pool().await;
    let fixture = provision(&pool, &["file.push", "file.pull"], 4096).await;
    let client = Client::new();
    let content = b"inline content".to_vec();

    let response = internal(&client, reqwest::Method::POST, "/internal/command-artifacts", &fixture)
        .header("content-type", "application/octet-stream")
        .header("x-filename", "inline.txt")
        .body(content.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let stored: Value = response.json().await.unwrap();
    let enqueued = enqueue_file_push(
        &client,
        &fixture,
        stored["artifact_id"].as_str().unwrap(),
        stored["sha256"].as_str().unwrap(),
    )
    .await;
    expect_status(enqueued, StatusCode::ACCEPTED).await;

    let bytes = b"legacy download".to_vec();
    let command_id = completed_command_with_artifact(&pool, &fixture, &bytes).await;
    let response = internal(
        &client,
        reqwest::Method::GET,
        &format!("/internal/commands/{command_id}/artifact"),
        &fixture,
    )
    .send()
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["x-sha256"], sha256_hex(&bytes).as_str());
    assert_eq!(response.bytes().await.unwrap().as_ref(), bytes.as_slice());
}

#[tokio::test]
#[ignore = "requires running Hecate API + PostgreSQL (E2E=1)"]
async fn ai_context_reports_tool_exposure() {
    if !e2e_enabled() {
        return;
    }
    let pool = pool().await;
    let fixture = provision(&pool, &["system.info"], 4096).await;
    let client = Client::new();
    let context = |client: Client, key: String| async move {
        client
            .get(format!("{}/internal/ai-context", base_url()))
            .header("x-internal-token", internal_token())
            .header("x-ai-api-key", key)
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()
    };
    let before = context(client.clone(), fixture.api_key.clone()).await;
    assert_eq!(before["identity"]["tool_exposure"], "full");

    sqlx::query("UPDATE ai_identities SET tool_exposure = 'core' WHERE id = $1")
        .bind(fixture.identity_id)
        .execute(&pool)
        .await
        .unwrap();
    let after = context(client.clone(), fixture.api_key.clone()).await;
    assert_eq!(after["identity"]["tool_exposure"], "core");

    let invalid = sqlx::query("UPDATE ai_identities SET tool_exposure = 'lazy' WHERE id = $1")
        .bind(fixture.identity_id)
        .execute(&pool)
        .await;
    assert!(invalid.is_err(), "check constraint must reject unknown modes");
}
