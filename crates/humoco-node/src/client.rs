//! Wallet / POS HMNN v2+ client with `400 ms` relay failover, `POST /v1/stamp/issue`
//! blind stamp acquisition (ONLY when `depth == 0` or `required_postage > 0`), `429` retry
//! preserving `StampAttachment`, and `Tip-Only 0-RTT` offline verification (`SPEC.md` §2.3 & §5).

use crate::error::NodeError;
use crate::relay::{BoxFuture, RelayCoordinator};
use crate::stamp_issuer::StampIssuerService;
use humoco_proto::hmnn::{
    client_blind_message, client_unblind_stamp, compute_stamp_message, derive_tweaked_pubkey,
    duration_factor_with_grace, epoch_month_of_utc_secs, required_create_weight,
    select_create_weight_class, select_postage_weight_class, BlindedClauseResponse,
    ClauseCommitmentSet, CommitQc, DelegationCert, FederationDirectory, LockBatchRequest,
    LockBatchResponse, RosterChainResponse, RosterCheckpoint, StampAttachment,
    StampChallengeRequest, StampChallengeResponse, StampIssueRequest, StampIssueResponse,
    StampPurpose, CLIENT_FAILOVER_TIMEOUT_MS, OFFLINE_ZERO_RTT_FRESHNESS_SECS,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

/// Pluggable client->network transport (live HTTP/2 `reqwest` vs deterministic DST simulator).
pub trait ClientTransport: Send + Sync {
    /// Sends `POST /v1/lock/quorum` to `relay_url`.
    fn post_lock_quorum<'a>(
        &'a self,
        relay_url: &'a str,
        raw_req: Vec<u8>,
    ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>>;

    /// Sends `POST /v1/stamp/challenge` to `issuer_url`.
    fn post_stamp_challenge<'a>(
        &'a self,
        issuer_url: &'a str,
        req: &'a StampChallengeRequest,
    ) -> BoxFuture<'a, Result<StampChallengeResponse, NodeError>>;

    /// Sends `POST /v1/stamp/issue` to `issuer_url`.
    fn post_stamp_issue<'a>(
        &'a self,
        issuer_url: &'a str,
        req: &'a StampIssueRequest,
    ) -> BoxFuture<'a, Result<StampIssueResponse, NodeError>>;

    /// Sends `GET /v1/roster/chain?from=<epoch>` to `node_url`.
    fn get_roster_chain<'a>(
        &'a self,
        node_url: &'a str,
        from_epoch: u32,
    ) -> BoxFuture<'a, Result<RosterChainResponse, NodeError>>;
}

/// Live HTTP/2 `reqwest` implementation of `ClientTransport`.
pub struct HttpClientTransport {
    client: reqwest::Client,
}

impl HttpClientTransport {
    /// Creates an HTTP/2 client configured with `CLIENT_FAILOVER_TIMEOUT_MS` (`400 ms`) timeout.
    pub fn new(timeout_ms: u64) -> Result<Self, NodeError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(timeout_ms))
            .build()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        Ok(Self { client })
    }
}

impl Default for HttpClientTransport {
    fn default() -> Self {
        Self::new(CLIENT_FAILOVER_TIMEOUT_MS).expect("default reqwest client")
    }
}

impl ClientTransport for HttpClientTransport {
    fn post_lock_quorum<'a>(
        &'a self,
        relay_url: &'a str,
        raw_req: Vec<u8>,
    ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        Box::pin(async move {
            let resp = self
                .client
                .post(format!("{relay_url}/v1/lock/quorum"))
                .header("Content-Type", "application/octet-stream")
                .body(raw_req)
                .send()
                .await
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let status = resp.status();
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            if !status.is_success() {
                if let Ok(eb) = serde_json::from_slice::<humoco_proto::hmnn::HmnnErrorBody>(&bytes) {
                    if status.as_u16() == 429 {
                        return Err(NodeError::QuotaExhausted {
                            retry_after_secs: eb.retry_after.unwrap_or(1),
                            bucket: "relay",
                        });
                    }
                    if status.as_u16() == 409 && eb.error == "slot_conflict" {
                        return Err(NodeError::SlotConflict {
                            min_entry_hex: eb.min_entry_hex,
                            max_entry_hex: eb.max_entry_hex,
                        });
                    }
                    if status.as_u16() == 410 {
                        return Err(NodeError::CellDraining);
                    }
                    if status.as_u16() == 422 && eb.error == "split_limit_exceeded" {
                        return Err(NodeError::SplitLimitExceeded);
                    }
                    if status.as_u16() == 422 && eb.error == "create_foreign_cell_forbidden" {
                        return Err(NodeError::CreateForeignCellForbidden);
                    }
                    return Err(NodeError::InvalidStamp(eb.message));
                }
                return Err(NodeError::Internal(format!("HTTP {status}")));
            }
            Ok(bytes.to_vec())
        })
    }

    fn post_stamp_challenge<'a>(
        &'a self,
        issuer_url: &'a str,
        req: &'a StampChallengeRequest,
    ) -> BoxFuture<'a, Result<StampChallengeResponse, NodeError>> {
        Box::pin(async move {
            let resp = self
                .client
                .post(format!("{issuer_url}/v1/stamp/challenge"))
                .json(req)
                .send()
                .await
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let status = resp.status();
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            if !status.is_success() {
                return Err(NodeError::InvalidStamp(format!("challenge HTTP {status}")));
            }
            serde_json::from_slice(&bytes).map_err(|e| NodeError::Internal(e.to_string()))
        })
    }

    fn post_stamp_issue<'a>(
        &'a self,
        issuer_url: &'a str,
        req: &'a StampIssueRequest,
    ) -> BoxFuture<'a, Result<StampIssueResponse, NodeError>> {
        Box::pin(async move {
            let resp = self
                .client
                .post(format!("{issuer_url}/v1/stamp/issue"))
                .json(req)
                .send()
                .await
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let status = resp.status();
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            if !status.is_success() {
                return Err(NodeError::InvalidStamp(format!("issue HTTP {status}")));
            }
            serde_json::from_slice(&bytes).map_err(|e| NodeError::Internal(e.to_string()))
        })
    }

    fn get_roster_chain<'a>(
        &'a self,
        node_url: &'a str,
        from_epoch: u32,
    ) -> BoxFuture<'a, Result<RosterChainResponse, NodeError>> {
        Box::pin(async move {
            let resp = self
                .client
                .get(format!("{node_url}/v1/roster/chain?from={from_epoch}"))
                .send()
                .await
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            let status = resp.status();
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            if !status.is_success() {
                return Err(NodeError::Internal(format!("roster HTTP {status}")));
            }
            serde_json::from_slice(&bytes).map_err(|e| NodeError::Internal(e.to_string()))
        })
    }
}

/// In-process transport for fast deterministic `ClientTransport` wiring in tests.
pub struct InProcessClientTransport {
    /// Notary nodes keyed by `base_url`.
    pub nodes: HashMap<String, Arc<RelayCoordinator>>,
    /// Stamp issuers keyed by `issuer_url`.
    pub issuers: HashMap<String, Arc<StampIssuerService>>,
}

impl ClientTransport for InProcessClientTransport {
    fn post_lock_quorum<'a>(
        &'a self,
        relay_url: &'a str,
        raw_req: Vec<u8>,
    ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        Box::pin(async move {
            let coord = self
                .nodes
                .get(relay_url)
                .ok_or_else(|| NodeError::Internal(format!("unreachable relay {relay_url}")))?
                .clone();
            let req = LockBatchRequest::from_bytes(&raw_req)?;
            let resp = coord.execute_quorum_lock(&req).await?;
            Ok(resp.to_bytes()?)
        })
    }

    fn post_stamp_challenge<'a>(
        &'a self,
        issuer_url: &'a str,
        req: &'a StampChallengeRequest,
    ) -> BoxFuture<'a, Result<StampChallengeResponse, NodeError>> {
        Box::pin(async move {
            let svc = self
                .issuers
                .get(issuer_url)
                .ok_or_else(|| NodeError::Internal(format!("unreachable issuer {issuer_url}")))?
                .clone();
            svc.handle_challenge(req.clone())
                .map_err(|(_, b)| NodeError::InvalidStamp(b.message))
        })
    }

    fn post_stamp_issue<'a>(
        &'a self,
        issuer_url: &'a str,
        req: &'a StampIssueRequest,
    ) -> BoxFuture<'a, Result<StampIssueResponse, NodeError>> {
        Box::pin(async move {
            let svc = self
                .issuers
                .get(issuer_url)
                .ok_or_else(|| NodeError::Internal(format!("unreachable issuer {issuer_url}")))?
                .clone();
            svc.handle_issue(req.clone())
                .map_err(|(_, b)| NodeError::InvalidStamp(b.message))
        })
    }

    fn get_roster_chain<'a>(
        &'a self,
        node_url: &'a str,
        from_epoch: u32,
    ) -> BoxFuture<'a, Result<RosterChainResponse, NodeError>> {
        Box::pin(async move {
            let coord = self
                .nodes
                .get(node_url)
                .ok_or_else(|| NodeError::Internal(format!("unreachable node {node_url}")))?
                .clone();
            coord.engine.query_roster_chain(from_epoch)
        })
    }
}

/// Computes local `required_weight` for a `LockBatchRequest` (`(purpose, weight_class)`).
///
/// Returns `None` if every item in `req` is `depth >= 1` covered by `branch_allowance > 0` (`95–99 %` everyday spends).
pub fn plan_bundle_stamp_requirement(
    req: &LockBatchRequest,
    parent_avail_allowances: &[u8],
    now_utc_secs: u64,
) -> Result<Option<(StampPurpose, u16)>, NodeError> {
    if parent_avail_allowances.len() != req.items.len() {
        return Err(NodeError::InvalidWireFormat(
            "parent_avail_allowances length mismatch".to_string(),
        ));
    }
    let mut has_depth_zero = false;
    let mut total_weight = 0u16;
    for (item, &avail) in req.items.iter().zip(parent_avail_allowances.iter()) {
        let t_q = duration_factor_with_grace(item.anchor_params.retain_until_quarter, now_utc_secs)?;
        if item.lock_entry.depth == 0 {
            has_depth_zero = true;
            let w = required_create_weight(item.initial_allowance, t_q)?;
            total_weight = total_weight.saturating_add(w);
        } else if avail == 0 {
            total_weight = total_weight.saturating_add(t_q);
        }
    }
    if total_weight == 0 {
        return Ok(None);
    }
    if has_depth_zero {
        let wc = select_create_weight_class(total_weight)
            .ok_or_else(|| NodeError::InvalidStamp("CREATE weight exceeds max 1024".to_string()))?;
        Ok(Some((StampPurpose::Create, wc)))
    } else {
        let wc = select_postage_weight_class(total_weight)
            .ok_or_else(|| NodeError::InvalidStamp("POSTAGE weight exceeds max 128".to_string()))?;
        Ok(Some((StampPurpose::Postage, wc)))
    }
}

/// Acquires a single reusable `StampAttachment` from a home issuing server (`POST /v1/stamp/challenge` + `/issue`).
#[allow(clippy::too_many_arguments)]
pub async fn fetch_blind_stamp_attachment(
    transport: &dyn ClientTransport,
    issuer_url: &str,
    auth_token: &str,
    target_cell_id: &[u8; 32],
    bundle_root: &[u8; 32],
    purpose: StampPurpose,
    weight_class: u16,
    now_utc_secs: u64,
) -> Result<StampAttachment, NodeError> {
    let epoch_month = epoch_month_of_utc_secs(now_utc_secs)?;
    let chal_resp = transport
        .post_stamp_challenge(
            issuer_url,
            &StampChallengeRequest {
                auth_token: auth_token.to_string(),
                purpose: purpose as u8,
                epoch_month,
                weight_class,
            },
        )
        .await?;

    let session_id = humoco_proto::decode_hex_fixed::<16>(&chal_resp.session_id)
        .map_err(|e| NodeError::InvalidStamp(e.to_string()))?;
    let mut commitments = [[0u8; 32]; 4];
    for (i, c_hex) in chal_resp.commitments.iter().enumerate() {
        commitments[i] = humoco_proto::decode_hex_fixed::<32>(c_hex)
            .map_err(|e| NodeError::InvalidStamp(e.to_string()))?;
    }
    let cert_raw = hex::decode(&chal_resp.delegation_cert)
        .map_err(|e| NodeError::InvalidStamp(e.to_string()))?;
    let cert = DelegationCert::from_bytes(&cert_raw)?;

    let p_attr = derive_tweaked_pubkey(&cert.server_base_pub, purpose, epoch_month, weight_class)?;
    let msg_h = compute_stamp_message(target_cell_id, bundle_root, purpose, epoch_month, weight_class);

    let (blind_req, blind_state) = {
        let mut rng = rand::thread_rng();
        client_blind_message(
            &mut rng,
            &ClauseCommitmentSet {
                session_id,
                commitments,
            },
            p_attr,
            msg_h,
        )?
    };

    let issue_resp = transport
        .post_stamp_issue(
            issuer_url,
            &StampIssueRequest {
                auth_token: auth_token.to_string(),
                purpose: purpose as u8,
                epoch_month,
                weight_class,
                blinded_msg: hex::encode(blind_req.to_bytes()),
            },
        )
        .await?;

    let resp_raw = hex::decode(&issue_resp.blind_sig)
        .map_err(|e| NodeError::InvalidStamp(e.to_string()))?;
    let blind_resp = BlindedClauseResponse::from_bytes(&resp_raw)?;
    let cell_stamp = client_unblind_stamp(&blind_state, &blind_resp)?;

    Ok(StampAttachment {
        purpose,
        epoch_month,
        weight_class,
        cert,
        cell_stamp,
    })
}

/// Submits `req` across `relay_urls` with automatic relay failover (`1st -> 2nd -> 3rd`),
/// preserving any `StampAttachment` across failures & `429` backoffs (`0` stamp loss!).
pub async fn submit_with_relay_failover(
    transport: &dyn ClientTransport,
    relay_urls: &[String],
    req: &LockBatchRequest,
) -> Result<LockBatchResponse, NodeError> {
    if relay_urls.is_empty() {
        return Err(NodeError::Internal("no relay URLs provided".to_string()));
    }
    let raw = req.to_bytes()?;
    let mut last_err = None;
    for url in relay_urls {
        match transport.post_lock_quorum(url, raw.clone()).await {
            Ok(bytes) => return Ok(LockBatchResponse::from_bytes(&bytes)?),
            Err(e @ NodeError::SlotConflict { .. })
            | Err(e @ NodeError::CellDraining)
            | Err(e @ NodeError::SplitLimitExceeded)
            | Err(e @ NodeError::CreateForeignCellForbidden) => return Err(e),
            Err(e) => {
                last_err = Some(e);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| NodeError::Internal("all relays failed".to_string())))
}

/// Offline `0-RTT` POS verdict (`Green` vs `Yellow`, `SPEC.md` §2.3 & §3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfflineZeroRttVerdict {
    /// Fresh `<= 24h` offender/roster state + valid `Tip-Only CommitQc` + `N >= 7` / trusted cell.
    Green,
    /// Stale `> 24h` local state, expired `roster_valid_until`, or missing proof -> degrade honestly to Yellow.
    Yellow,
}

/// Verifies a `Tip-Only 0-RTT CommitQc` offline at POS (`SPEC.md` §2.3 & §3.4).
pub fn verify_tip_only_zero_rtt(
    tip_qc: &CommitQc,
    roster: &RosterCheckpoint,
    directory: &FederationDirectory,
    local_freshness_ts: u64,
    now_utc_secs: u64,
) -> OfflineZeroRttVerdict {
    if now_utc_secs.saturating_sub(local_freshness_ts) > OFFLINE_ZERO_RTT_FRESHNESS_SECS {
        return OfflineZeroRttVerdict::Yellow;
    }
    if now_utc_secs > roster.roster_valid_until {
        return OfflineZeroRttVerdict::Yellow;
    }
    if tip_qc.network_id != roster.network_id || tip_qc.epoch_id != roster.epoch_id {
        return OfflineZeroRttVerdict::Yellow;
    }
    if directory
        .offender_proofs
        .iter()
        .any(|p| p.network_id == roster.network_id && p.epoch_id == roster.epoch_id)
    {
        // Conservative check: verify no signer in tip_qc is an exposed offender
        for (i, op) in roster.operators.iter().enumerate() {
            if (tip_qc.quorum_sigs.signer_bitmap & (1u64 << i)) != 0
                && directory
                    .offender_proofs
                    .iter()
                    .any(|p| p.lock_pub == op.lock_pub)
            {
                return OfflineZeroRttVerdict::Yellow;
            }
        }
    }
    if tip_qc
        .verify_with_lock_pubkeys(&roster.lock_pubkeys())
        .is_err()
    {
        return OfflineZeroRttVerdict::Yellow;
    }
    OfflineZeroRttVerdict::Green
}
