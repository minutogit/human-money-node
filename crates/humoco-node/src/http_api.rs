//! HTTP/2 `axum` server implementing all 10 normative blind notary routes (`SPEC.md` §6.3).

use crate::error::NodeError;
use crate::relay::RelayCoordinator;
use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use humoco_proto::hmnn::{
    DirectoryResponse, GovernanceProposal, LockBatchRequest, PeerPulsePayload, MAX_DIRECTORY_BYTES,
};
use serde::Deserialize;
use std::sync::Arc;
use tokio::sync::Semaphore;

/// Shared `axum` application state.
#[derive(Clone)]
pub struct HttpAppState {
    /// Relay coordinator + node engine.
    pub coordinator: Arc<RelayCoordinator>,
    /// Isolated read semaphore (`GET /v1/lock/{anchor_id}`, max 25% worker capacity).
    pub read_semaphore: Arc<Semaphore>,
    /// Strict sync stream semaphore (`<= 4` concurrent peers for `/v1/sync/delta` & `/v1/snapshot/{epoch}`).
    pub sync_semaphore: Arc<Semaphore>,
}

impl HttpAppState {
    /// Builds default server state with isolated read and sync worker pools.
    pub fn new(coordinator: Arc<RelayCoordinator>) -> Self {
        Self {
            coordinator,
            read_semaphore: Arc::new(Semaphore::new(16)),
            sync_semaphore: Arc::new(Semaphore::new(4)),
        }
    }
}

/// Builds the `axum::Router` containing all 10 normative blind notary routes (`SPEC.md` §6.3).
pub fn build_notary_router(state: HttpAppState) -> Router {
    Router::new()
        // Client <-> Notary (4)
        .route("/v1/lock/quorum", post(post_lock_quorum))
        .route("/v1/lock/:anchor_id", get(get_anchor_locks))
        .route("/v1/roster/chain", get(get_roster_chain))
        .route("/v1/directory", get(get_directory))
        // Server <-> Server (4, X-Hmnn-* authenticated)
        .route("/v1/lock", post(post_peer_lock))
        .route("/v1/sync/delta", get(get_sync_delta))
        .route("/v1/snapshot/:epoch", get(get_snapshot_epoch))
        .route("/v1/peer/pulse", post(post_peer_pulse))
        // Ops & Governance (2)
        .route("/v1/status", get(get_status))
        .route(
            "/v1/governance/proposals",
            get(get_proposals).post(post_proposal),
        )
        .with_state(state)
}

fn attach_epoch_headers(headers: &mut HeaderMap, epoch_id: u32, network_id: &[u8; 32]) {
    if let Ok(v) = HeaderValue::from_str(&epoch_id.to_string()) {
        headers.insert(HeaderName::from_static("x-hmnn-epoch"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&hex::encode(network_id)) {
        headers.insert(HeaderName::from_static("x-hmnn-network"), v);
    }
}

fn error_response(err: NodeError, epoch_id: u32, network_id: &[u8; 32]) -> Response {
    let (status_u16, body) = err.to_http_parts();
    let status = StatusCode::from_u16(status_u16).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut resp = (status, Json(body)).into_response();
    attach_epoch_headers(resp.headers_mut(), epoch_id, network_id);
    if let NodeError::QuotaExhausted {
        retry_after_secs, ..
    } = err
    {
        if let Ok(v) = HeaderValue::from_str(&retry_after_secs.to_string()) {
            resp.headers_mut()
                .insert(HeaderName::from_static("retry-after"), v);
        }
    }
    resp
}

fn meta_ids(state: &HttpAppState) -> (u32, [u8; 32]) {
    state
        .coordinator
        .engine
        .storage
        .get_cell_meta()
        .map(|m| (m.active_roster_epoch, m.network_id))
        .unwrap_or((0, [0u8; 32]))
}

fn binary_ok(bytes: Vec<u8>, epoch_id: u32, network_id: &[u8; 32]) -> Response {
    let mut resp = (
        StatusCode::OK,
        [(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("application/octet-stream"),
        )],
        bytes,
    )
        .into_response();
    attach_epoch_headers(resp.headers_mut(), epoch_id, network_id);
    resp
}

fn json_ok<T: serde::Serialize>(val: &T, epoch_id: u32, network_id: &[u8; 32]) -> Response {
    let mut resp = (StatusCode::OK, Json(val)).into_response();
    attach_epoch_headers(resp.headers_mut(), epoch_id, network_id);
    resp
}

fn verify_peer_headers(
    state: &HttpAppState,
    headers: &HeaderMap,
    method: &str,
    path_and_query: &str,
    raw_body: &[u8],
    allow_candidate: bool,
) -> Result<[u8; 32], NodeError> {
    let get_h = |name: &str| -> Result<&str, NodeError> {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| NodeError::UnauthorizedPeer(format!("missing header {name}")))
    };
    let pub_hex = get_h("x-hmnn-peer-pub")?;
    let ts_str = get_h("x-hmnn-timestamp")?;
    let nonce_hex = get_h("x-hmnn-nonce")?;
    let sig_hex = get_h("x-hmnn-sig")?;
    state.coordinator.engine.verify_peer_auth(
        pub_hex,
        ts_str,
        nonce_hex,
        sig_hex,
        method,
        path_and_query,
        raw_body,
        allow_candidate,
    )
}

async fn post_lock_quorum(State(state): State<HttpAppState>, body: Bytes) -> Response {
    let (epoch_id, network_id) = meta_ids(&state);
    let req = match LockBatchRequest::from_bytes(&body) {
        Ok(r) => r,
        Err(e) => return error_response(e.into(), epoch_id, &network_id),
    };
    match state.coordinator.execute_quorum_lock(&req).await {
        Ok(resp) => match resp.to_bytes() {
            Ok(bytes) => binary_ok(bytes, resp.epoch_id, &network_id),
            Err(e) => error_response(e.into(), epoch_id, &network_id),
        },
        Err(e) => error_response(e, epoch_id, &network_id),
    }
}

#[derive(Deserialize)]
struct AnchorQuery {
    min_depth: Option<u32>,
}

async fn get_anchor_locks(
    State(state): State<HttpAppState>,
    Path(anchor_hex): Path<String>,
    Query(q): Query<AnchorQuery>,
) -> Response {
    let (epoch_id, network_id) = meta_ids(&state);
    let _permit = match state.read_semaphore.try_acquire() {
        Ok(p) => p,
        Err(_) => {
            return error_response(
                NodeError::QuotaExhausted {
                    retry_after_secs: 1,
                    bucket: "read_pool",
                },
                epoch_id,
                &network_id,
            )
        }
    };
    let anchor_id = match humoco_proto::decode_hex_fixed::<32>(&anchor_hex) {
        Ok(a) => a,
        Err(e) => {
            return error_response(
                NodeError::InvalidWireFormat(e.to_string()),
                epoch_id,
                &network_id,
            )
        }
    };
    match state
        .coordinator
        .engine
        .query_anchor_locks(&anchor_id, q.min_depth.unwrap_or(0))
    {
        Ok(resp) => match resp.to_bytes() {
            Ok(bytes) => binary_ok(bytes, resp.epoch_id, &network_id),
            Err(e) => error_response(e.into(), epoch_id, &network_id),
        },
        Err(e) => error_response(e, epoch_id, &network_id),
    }
}

#[derive(Deserialize)]
struct RosterChainQuery {
    from: Option<u32>,
}

async fn get_roster_chain(
    State(state): State<HttpAppState>,
    Query(q): Query<RosterChainQuery>,
) -> Response {
    let (epoch_id, network_id) = meta_ids(&state);
    match state
        .coordinator
        .engine
        .query_roster_chain(q.from.unwrap_or(0))
    {
        Ok(chain) => json_ok(&chain, chain.current_epoch_id, &network_id),
        Err(e) => error_response(e, epoch_id, &network_id),
    }
}

async fn get_directory(State(state): State<HttpAppState>) -> Response {
    let (epoch_id, network_id) = meta_ids(&state);
    match state.coordinator.engine.storage.get_directory() {
        Ok(Some(dir)) => match dir.to_bytes() {
            Ok(raw) if raw.len() <= MAX_DIRECTORY_BYTES => {
                let resp = DirectoryResponse {
                    directory_hex: hex::encode(raw),
                    directory: dir,
                };
                json_ok(&resp, epoch_id, &network_id)
            }
            Ok(_) => error_response(
                NodeError::Internal("directory exceeds 64 KiB".to_string()),
                epoch_id,
                &network_id,
            ),
            Err(e) => error_response(e.into(), epoch_id, &network_id),
        },
        Ok(None) => error_response(
            NodeError::Internal("FederationDirectory not initialized".to_string()),
            epoch_id,
            &network_id,
        ),
        Err(e) => error_response(e, epoch_id, &network_id),
    }
}

async fn post_peer_lock(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (epoch_id, network_id) = meta_ids(&state);
    if let Err(e) = verify_peer_headers(&state, &headers, "POST", "/v1/lock", &body, false) {
        return error_response(e, epoch_id, &network_id);
    }
    let req = match LockBatchRequest::from_bytes(&body) {
        Ok(r) => r,
        Err(e) => return error_response(e.into(), epoch_id, &network_id),
    };
    // Every sibling independently runs Steps 1–4 (`SPEC.md` §5.3)!
    match state.coordinator.engine.process_lock_batch(&req, false) {
        Ok(resp) => match resp.to_bytes() {
            Ok(bytes) => binary_ok(bytes, resp.epoch_id, &network_id),
            Err(e) => error_response(e.into(), epoch_id, &network_id),
        },
        Err(e) => error_response(e, epoch_id, &network_id),
    }
}

#[derive(Deserialize)]
struct DeltaQuery {
    since_seq: Option<u64>,
    limit: Option<u16>,
}

async fn get_sync_delta(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    Query(q): Query<DeltaQuery>,
) -> Response {
    let (epoch_id, network_id) = meta_ids(&state);
    let _permit = match state.sync_semaphore.try_acquire() {
        Ok(p) => p,
        Err(_) => {
            return error_response(
                NodeError::QuotaExhausted {
                    retry_after_secs: 1,
                    bucket: "sync_pool",
                },
                epoch_id,
                &network_id,
            )
        }
    };
    let pq = uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/v1/sync/delta");
    if let Err(e) = verify_peer_headers(&state, &headers, "GET", pq, &[], true) {
        return error_response(e, epoch_id, &network_id);
    }
    match state.coordinator.engine.query_delta_page(
        q.since_seq.unwrap_or(0),
        usize::from(q.limit.unwrap_or(500)),
    ) {
        Ok(page) => match page.to_bytes() {
            Ok(bytes) => binary_ok(bytes, page.epoch_id, &network_id),
            Err(e) => error_response(e.into(), epoch_id, &network_id),
        },
        Err(e) => error_response(e, epoch_id, &network_id),
    }
}

#[derive(Deserialize)]
struct SnapshotQuery {
    cursor: Option<u64>,
    bucket: Option<String>,
}

async fn get_snapshot_epoch(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    Path(snap_epoch): Path<u32>,
    Query(q): Query<SnapshotQuery>,
) -> Response {
    let (epoch_id, network_id) = meta_ids(&state);
    let _permit = match state.sync_semaphore.try_acquire() {
        Ok(p) => p,
        Err(_) => {
            return error_response(
                NodeError::QuotaExhausted {
                    retry_after_secs: 1,
                    bucket: "sync_pool",
                },
                epoch_id,
                &network_id,
            )
        }
    };
    let pq = uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/v1/snapshot");
    if let Err(e) = verify_peer_headers(&state, &headers, "GET", pq, &[], true) {
        return error_response(e, epoch_id, &network_id);
    }
    let bucket_filter = match q.bucket {
        Some(ref b_hex) => match humoco_proto::decode_hex_fixed::<1>(b_hex) {
            Ok(b) => Some(b[0]),
            Err(e) => {
                return error_response(
                    NodeError::InvalidWireFormat(e.to_string()),
                    epoch_id,
                    &network_id,
                )
            }
        },
        None => None,
    };
    match state.coordinator.engine.query_snapshot_page(
        snap_epoch,
        q.cursor.unwrap_or(0),
        bucket_filter,
    ) {
        Ok(page) => match page.to_bytes() {
            Ok(bytes) => binary_ok(bytes, epoch_id, &network_id),
            Err(e) => error_response(e.into(), epoch_id, &network_id),
        },
        Err(e) => error_response(e, epoch_id, &network_id),
    }
}

async fn post_peer_pulse(
    State(state): State<HttpAppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (epoch_id, network_id) = meta_ids(&state);
    let auth_peer_pub =
        match verify_peer_headers(&state, &headers, "POST", "/v1/peer/pulse", &body, false) {
            Ok(p) => p,
            Err(e) => return error_response(e, epoch_id, &network_id),
        };
    let pulse: PeerPulsePayload = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(e) => {
            return error_response(
                NodeError::InvalidWireFormat(e.to_string()),
                epoch_id,
                &network_id,
            )
        }
    };
    match state
        .coordinator
        .engine
        .handle_authenticated_peer_pulse(auth_peer_pub, &pulse)
    {
        Ok(resp) => json_ok(&resp, resp.epoch_id, &network_id),
        Err(e) => error_response(e, epoch_id, &network_id),
    }
}

async fn get_status(State(state): State<HttpAppState>) -> Response {
    let (epoch_id, network_id) = meta_ids(&state);
    match state.coordinator.engine.query_status() {
        Ok(st) => json_ok(&st, st.roster_epoch_id, &network_id),
        Err(e) => error_response(e, epoch_id, &network_id),
    }
}

async fn get_proposals(State(state): State<HttpAppState>) -> Response {
    let (epoch_id, network_id) = meta_ids(&state);
    let props = state.coordinator.engine.list_proposals();
    json_ok(&props, epoch_id, &network_id)
}

async fn post_proposal(
    State(state): State<HttpAppState>,
    Json(proposal): Json<GovernanceProposal>,
) -> Response {
    let (epoch_id, network_id) = meta_ids(&state);
    match state.coordinator.engine.submit_proposal(proposal) {
        Ok(activated) => json_ok(
            &serde_json::json!({ "activated": activated }),
            epoch_id,
            &network_id,
        ),
        Err(e) => error_response(e, epoch_id, &network_id),
    }
}
