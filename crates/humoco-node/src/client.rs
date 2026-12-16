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
    ClauseCommitmentSet, CommitQc, DelegationCert, FederationDirectory, HotKeyRevocation,
    LockBatchRequest, LockBatchResponse, RosterChainResponse, RosterCheckpoint, StampAttachment,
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
                if let Ok(eb) = serde_json::from_slice::<humoco_proto::hmnn::HmnnErrorBody>(&bytes)
                {
                    return Err(NodeError::from_http_parts(status.as_u16(), eb, "relay"));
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
        let t_q =
            duration_factor_with_grace(item.anchor_params.retain_until_quarter, now_utc_secs)?;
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

/// Prioritizes candidate HMNN spend inputs with remaining `branch_allowance > 0` ahead of
/// exhausted inputs (`0`) while preserving relative tie order (`B9` Option 1).
pub fn prioritize_hmnn_inputs_by_allowance<T>(
    inputs: &mut [T],
    avail_allowance: impl Fn(&T) -> u8,
) {
    inputs.sort_by(|a, b| {
        let aa = avail_allowance(a);
        let ab = avail_allowance(b);
        (ab > 0).cmp(&(aa > 0)).then_with(|| ab.cmp(&aa))
    });
}

/// Plans stamp needs for `req` and acquires a blind `StampAttachment` only when required.
///
/// - Returns `Ok(None)` when every item has `depth >= 1` covered by `branch_allowance > 0`
///   even if `issuer` is `None` (no account needed).
/// - Returns `Err(NodeError::PostageAccountRequired)` when `branch_allowance == 0` requires
///   a `POSTAGE` stamp and no issuing cell account (`issuer == None`) is configured.
pub async fn plan_or_fetch_batch_stamp(
    transport: &dyn ClientTransport,
    issuer: Option<(&str, &str)>,
    req: &LockBatchRequest,
    parent_avail_allowances: &[u8],
    target_cell_id: &[u8; 32],
    now_utc_secs: u64,
) -> Result<Option<StampAttachment>, NodeError> {
    let Some((purpose, weight_class)) =
        plan_bundle_stamp_requirement(req, parent_avail_allowances, now_utc_secs)?
    else {
        return Ok(None);
    };

    let Some((issuer_url, auth_token)) = issuer else {
        return Err(match purpose {
            StampPurpose::Postage => NodeError::PostageAccountRequired {
                target_cell_id: *target_cell_id,
                required_weight: weight_class,
            },
            StampPurpose::Create => NodeError::StampRequired,
        });
    };

    let bundle_root = req.bundle_root()?;
    let attachment = fetch_blind_stamp_attachment(
        transport,
        issuer_url,
        auth_token,
        target_cell_id,
        &bundle_root,
        purpose,
        weight_class,
        now_utc_secs,
    )
    .await?;
    Ok(Some(attachment))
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
    let msg_h = compute_stamp_message(
        target_cell_id,
        bundle_root,
        purpose,
        epoch_month,
        weight_class,
    );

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

    let resp_raw =
        hex::decode(&issue_resp.blind_sig).map_err(|e| NodeError::InvalidStamp(e.to_string()))?;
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
            | Err(e @ NodeError::AnchorRootExists)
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
    hot_key_revocations: &[HotKeyRevocation],
    local_freshness_ts: u64,
    now_utc_secs: u64,
) -> OfflineZeroRttVerdict {
    if now_utc_secs.saturating_sub(local_freshness_ts) > OFFLINE_ZERO_RTT_FRESHNESS_SECS {
        return OfflineZeroRttVerdict::Yellow;
    }
    if now_utc_secs > roster.roster_valid_until || now_utc_secs > directory.valid_until {
        return OfflineZeroRttVerdict::Yellow;
    }
    if tip_qc.network_id != roster.network_id || tip_qc.epoch_id != roster.epoch_id {
        return OfflineZeroRttVerdict::Yellow;
    }
    // Check all signers against cross-epoch offender proofs (<= roster.epoch_id) & active hot-key revocations
    for (i, op) in roster.operators.iter().enumerate() {
        if (tip_qc.quorum_sigs.signer_bitmap & (1u64 << i)) != 0 {
            let is_offender = directory.offender_proofs.iter().any(|p| {
                p.network_id == roster.network_id
                    && p.epoch_id <= roster.epoch_id
                    && p.lock_pub == op.lock_pub
            });
            let is_revoked = hot_key_revocations.iter().any(|r| {
                r.network_id == roster.network_id
                    && r.epoch_id == roster.epoch_id
                    && r.old_lock_pub == op.lock_pub
            });
            if is_offender || is_revoked {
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

#[cfg(test)]
mod tests {
    use super::*;
    use humoco_proto::hmnn::{ymd_first_utc_secs, HmnnAnchorParams, LockBatchItem};
    use humoco_proto::{encode_quarter, LockEntry, HOP_ENCRYPTED_PAYLOAD_LEN};

    struct PanicTransport;

    impl ClientTransport for PanicTransport {
        fn post_lock_quorum<'a>(
            &'a self,
            _relay_url: &'a str,
            _raw_req: Vec<u8>,
        ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
            Box::pin(async { unreachable!("transport must not be called") })
        }

        fn post_stamp_challenge<'a>(
            &'a self,
            _issuer_url: &'a str,
            _req: &'a StampChallengeRequest,
        ) -> BoxFuture<'a, Result<StampChallengeResponse, NodeError>> {
            Box::pin(async { unreachable!("transport must not be called") })
        }

        fn post_stamp_issue<'a>(
            &'a self,
            _issuer_url: &'a str,
            _req: &'a StampIssueRequest,
        ) -> BoxFuture<'a, Result<StampIssueResponse, NodeError>> {
            Box::pin(async { unreachable!("transport must not be called") })
        }

        fn get_roster_chain<'a>(
            &'a self,
            _node_url: &'a str,
            _from_epoch: u32,
        ) -> BoxFuture<'a, Result<RosterChainResponse, NodeError>> {
            Box::pin(async { unreachable!("transport must not be called") })
        }
    }

    fn dummy_item(network_id: [u8; 32], retain_q: u16, depth: u32) -> LockBatchItem {
        LockBatchItem {
            anchor_params: HmnnAnchorParams {
                network_id,
                creator_root_pub: [1u8; 32],
                retain_until_quarter: retain_q,
            },
            lock_entry: LockEntry {
                slot: [2u8; 32],
                parent_slot: if depth == 0 { [0u8; 32] } else { [3u8; 32] },
                output_branch: 0,
                depth,
                child_lock: [4u8; 32],
                sender_pubkey: [5u8; 32],
                receiver_pubkey_hash: [6u8; 32],
                change_pubkey_hash: None,
                causal_sig: [7u8; 64],
                root_mig_sig: if depth == 0 { Some([8u8; 64]) } else { None },
                encrypted_payload: [9u8; HOP_ENCRYPTED_PAYLOAD_LEN],
                pow_nonce: 0,
            },
            initial_allowance: if depth == 0 { 127 } else { 0 },
            qc_hint: None,
        }
    }

    #[test]
    fn b9_prioritize_hmnn_inputs_preserves_allowance_and_tie_order() {
        let mut items = vec![
            ("zero_first", 0u8),
            ("low_allow", 2),
            ("high_a", 12),
            ("zero_second", 0),
            ("high_b", 12),
        ];
        prioritize_hmnn_inputs_by_allowance(&mut items, |x| x.1);
        let ids: Vec<&str> = items.iter().map(|x| x.0).collect();
        assert_eq!(
            ids,
            vec!["high_a", "high_b", "low_allow", "zero_first", "zero_second"]
        );
    }

    #[tokio::test]
    async fn b9_plan_or_fetch_batch_stamp_handles_allowance_vs_missing_postage_account() {
        let tr = PanicTransport;
        let cell_id = [0xAAu8; 32];
        let now = ymd_first_utc_secs(2026, 12).unwrap() + 86_400;
        let retain_q = encode_quarter(2027, 4).unwrap();

        let spend_req = LockBatchRequest {
            version: 1,
            items: vec![dummy_item(cell_id, retain_q, 1)],
            stamp_attachment: None,
        };

        // 1. Covered by branch_allowance > 0 -> Ok(None) with zero issuer calls even when issuer is None
        let free = plan_or_fetch_batch_stamp(&tr, None, &spend_req, &[1], &cell_id, now)
            .await
            .unwrap();
        assert!(free.is_none());

        // 2. Exhausted allowance (0) without issuer -> explicit NodeError::PostageAccountRequired
        let err = plan_or_fetch_batch_stamp(&tr, None, &spend_req, &[0], &cell_id, now)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                NodeError::PostageAccountRequired {
                    target_cell_id,
                    required_weight: 4
                } if target_cell_id == cell_id
            ),
            "expected PostageAccountRequired, got {err:?}"
        );
        assert!(err.to_string().contains("POSTAGE stamps"));
        assert_eq!(err.to_http_parts().1.error, "postage_account_required");

        // 3. depth == 0 without issuer -> NodeError::StampRequired
        let create_req = LockBatchRequest {
            version: 1,
            items: vec![dummy_item(cell_id, retain_q, 0)],
            stamp_attachment: None,
        };
        let create_err = plan_or_fetch_batch_stamp(&tr, None, &create_req, &[0], &cell_id, now)
            .await
            .unwrap_err();
        assert!(matches!(create_err, NodeError::StampRequired));
    }
}
