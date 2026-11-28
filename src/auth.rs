// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Secrets
// SPDX-License-Identifier: Apache-2.0

//! Auth token verification for Sentin8:Secrets.
//!
//! Re-exports the shared types from the sentin8-auth-client SDK and provides
//! thin wrappers matching the storage call-site shape (taking
//! `&SecretsConfig` + `&HeaderMap`).

use axum::http::{HeaderMap, StatusCode};

use crate::config::SecretsConfig;

pub use sentin8::auth::client::AuthContext;

/// Verify the Bearer token and return the auth context.
pub async fn verify_token(
    config: &SecretsConfig,
    headers: &HeaderMap,
) -> Result<AuthContext, (StatusCode, String)> {
    sentin8::auth::client::verify_bearer_token(&config.auth_client, headers).await
}

/// Certificate-first authentication with a bearer fallback (auth DESIGN
/// §4.3f). An enrolled platform workload presents its Acme client certificate
/// in the TLS handshake; the TLS layer CA-verifies it and injects
/// `X-Sentin8-Client-Cert-Subject` (stripping client-supplied copies), and the
/// boot-loaded registry map resolves that workload to its scopes. This is the
/// path a service such as Sentin8:AI uses to resolve `secrets://ai/<name>` -
/// it holds no user token and mints none.
///
/// Returns `Ok(None)` when the request carried no client certificate so the
/// caller can fall through to the bearer path; an unenrolled or disabled
/// workload is a hard 401 (fail-closed).
pub async fn verify_cert_identity(
    registry: &sentin8::auth::workload_registry::WorkloadMap,
    headers: &HeaderMap,
) -> Result<Option<sentin8::auth::client::WorkloadIdentity>, (StatusCode, String)> {
    sentin8::auth::client::resolve_workload_identity(registry, headers).await
}

/// Extract the raw bearer token (compact JWT) from the Authorization
/// header, without verifying. Used for the bus-inbox publisher columns
/// (`publisher_id_token`) - the row already went through `verify_token`,
/// so this is audit context, not an authorization decision.
pub fn raw_bearer_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .or_else(|| headers.get("authorization"))
        .and_then(|v| v.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(|s| s.trim().to_string())
}
