//! Relay coordinator (`POST /v1/lock/quorum` -> `POST /v1/lock` 1:1 forwarding),
//! `PeerTransport` abstraction (`HttpPeerTransport` + DST `SimPeerTransport`), and Shadow-Warm-Up.

use crate::clock::Clock;
use crate::engine::NodeEngine;
use crate::error::NodeError;
use humoco_proto::hmnn::{
    quorum_threshold, sign_peer_envelope, BatchLockOutcome, CommitQc, DeltaPageResponse,
    HmnnEquivocationProof, HmnnShardReceipt, LockBatchItem, LockBatchRequest, LockBatchResponse,
    PeerPulsePayload, SnapshotPageResponse,
};
use rand::RngCore;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

/// Boxed async result helper so `PeerTransport` stays object-safe without `async-trait`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Server-to-server transport abstraction (live HTTP/2 `reqwest` vs deterministic DST simulator).
pub trait PeerTransport: Send + Sync {
    /// Sends `POST /v1/lock` (`application/octet-stream`) to `peer_url`.
    fn post_lock<'a>(
        &'a self,
        peer_url: &'a str,
        raw_req: Vec<u8>,
    ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>>;

    /// Sends `GET /v1/sync/delta?since_seq=<u64>` to `peer_url`.
    fn get_delta<'a>(
        &'a self,
        peer_url: &'a str,
        since_seq: u64,
        limit: u16,
    ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>>;

    /// Sends `GET /v1/snapshot/{epoch}?cursor=<u64>` to `peer_url`.
    fn get_snapshot<'a>(
        &'a self,
        peer_url: &'a str,
        epoch_id: u32,
        cursor: u64,
        bucket: Option<u8>,
    ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>>;

    /// Sends `POST /v1/peer/pulse` (JSON) to `peer_url`.
    fn post_pulse<'a>(
        &'a self,
        peer_url: &'a str,
        pulse: &'a PeerPulsePayload,
    ) -> BoxFuture<'a, Result<PeerPulsePayload, NodeError>>;
}

/// Live HTTP/2 keep-alive `PeerTransport` using `reqwest` and proxy-safe `X-Hmnn-*` headers.
pub struct HttpPeerTransport {
    client: reqwest::Client,
    lock_sk: ed25519_dalek::SigningKey,
    clock: Arc<dyn Clock>,
}

impl HttpPeerTransport {
    /// Creates an HTTP/2 keep-alive transport signing outbound peer envelopes with `lock_sk`.
    pub fn new(
        lock_sk: ed25519_dalek::SigningKey,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, NodeError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .pool_max_idle_per_host(8)
            .build()
            .map_err(|e| NodeError::Internal(e.to_string()))?;
        Ok(Self {
            client,
            lock_sk,
            clock,
        })
    }

    fn auth_headers(
        &self,
        method: &str,
        path_and_query: &str,
        body: &[u8],
    ) -> [(String, String); 4] {
        let mut nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut nonce);
        let ts = self.clock.now_utc_secs();
        let (pub_h, ts_h, nonce_h, sig_h) =
            sign_peer_envelope(&self.lock_sk, method, path_and_query, ts, &nonce, body);
        [
            ("X-Hmnn-Peer-Pub".to_string(), pub_h),
            ("X-Hmnn-Timestamp".to_string(), ts_h),
            ("X-Hmnn-Nonce".to_string(), nonce_h),
            ("X-Hmnn-Sig".to_string(), sig_h),
        ]
    }
}

impl PeerTransport for HttpPeerTransport {
    fn post_lock<'a>(
        &'a self,
        peer_url: &'a str,
        raw_req: Vec<u8>,
    ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        Box::pin(async move {
            let headers = self.auth_headers("POST", "/v1/lock", &raw_req);
            let url = format!("{peer_url}/v1/lock");
            let mut req = self
                .client
                .post(&url)
                .header("Content-Type", "application/octet-stream");
            for (k, v) in headers {
                req = req.header(k, v);
            }
            let resp = req
                .body(raw_req)
                .send()
                .await
                .map_err(|e| NodeError::Internal(format!("peer post_lock failed: {e}")))?;
            let status = resp.status();
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            if !status.is_success() {
                return Err(parse_http_error(status.as_u16(), &bytes));
            }
            Ok(bytes.to_vec())
        })
    }

    fn get_delta<'a>(
        &'a self,
        peer_url: &'a str,
        since_seq: u64,
        limit: u16,
    ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        Box::pin(async move {
            let pq = format!("/v1/sync/delta?since_seq={since_seq}&limit={limit}");
            let headers = self.auth_headers("GET", &pq, &[]);
            let url = format!("{peer_url}{pq}");
            let mut req = self.client.get(&url);
            for (k, v) in headers {
                req = req.header(k, v);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| NodeError::Internal(format!("peer get_delta failed: {e}")))?;
            let status = resp.status();
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            if !status.is_success() {
                return Err(parse_http_error(status.as_u16(), &bytes));
            }
            Ok(bytes.to_vec())
        })
    }

    fn get_snapshot<'a>(
        &'a self,
        peer_url: &'a str,
        epoch_id: u32,
        cursor: u64,
        bucket: Option<u8>,
    ) -> BoxFuture<'a, Result<Vec<u8>, NodeError>> {
        Box::pin(async move {
            let pq = match bucket {
                Some(b) => format!("/v1/snapshot/{epoch_id}?cursor={cursor}&bucket={b:02x}"),
                None => format!("/v1/snapshot/{epoch_id}?cursor={cursor}"),
            };
            let headers = self.auth_headers("GET", &pq, &[]);
            let url = format!("{peer_url}{pq}");
            let mut req = self.client.get(&url);
            for (k, v) in headers {
                req = req.header(k, v);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| NodeError::Internal(format!("peer get_snapshot failed: {e}")))?;
            let status = resp.status();
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            if !status.is_success() {
                return Err(parse_http_error(status.as_u16(), &bytes));
            }
            Ok(bytes.to_vec())
        })
    }

    fn post_pulse<'a>(
        &'a self,
        peer_url: &'a str,
        pulse: &'a PeerPulsePayload,
    ) -> BoxFuture<'a, Result<PeerPulsePayload, NodeError>> {
        Box::pin(async move {
            let body = serde_json::to_vec(pulse).map_err(|e| NodeError::Internal(e.to_string()))?;
            let headers = self.auth_headers("POST", "/v1/peer/pulse", &body);
            let url = format!("{peer_url}/v1/peer/pulse");
            let mut req = self
                .client
                .post(&url)
                .header("Content-Type", "application/json");
            for (k, v) in headers {
                req = req.header(k, v);
            }
            let resp = req
                .body(body)
                .send()
                .await
                .map_err(|e| NodeError::Internal(format!("peer post_pulse failed: {e}")))?;
            let status = resp.status();
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| NodeError::Internal(e.to_string()))?;
            if !status.is_success() {
                return Err(parse_http_error(status.as_u16(), &bytes));
            }
            serde_json::from_slice(&bytes).map_err(|e| NodeError::Internal(e.to_string()))
        })
    }
}

fn parse_http_error(status: u16, bytes: &[u8]) -> NodeError {
    if let Ok(body) = serde_json::from_slice::<humoco_proto::hmnn::HmnnErrorBody>(bytes) {
        return NodeError::from_http_parts(status, body, "remote_peer");
    }
    NodeError::Internal(format!("HTTP {status}"))
}

/// Relay coordinator driving `POST /v1/lock/quorum` (`1:1` forwarding + `CommitQc` aggregation)
/// and catch-up / Shadow-Warm-Up synchronization.
pub struct RelayCoordinator {
    /// Local node engine.
    pub engine: Arc<NodeEngine>,
    /// Server-to-server transport.
    pub transport: Arc<dyn PeerTransport>,
}

impl RelayCoordinator {
    /// Creates a `RelayCoordinator`.
    pub fn new(engine: Arc<NodeEngine>, transport: Arc<dyn PeerTransport>) -> Self {
        Self { engine, transport }
    }

    /// Executes `POST /v1/lock/quorum`:
    /// 1. Validates & commits locally via `engine.process_lock_batch(req, false)`.
    /// 2. Forwards `(LockBatchRequest, optional StampAttachment)` **1:1 unmodified** to all `N - 1`
    ///    siblings via `POST /v1/lock`.
    /// 3. Aggregates `>= Q(N)` verified `HmnnShardReceipt`s into `CommitQc`s (or returns existing `CommitQc`s).
    /// 4. Applies `CommitQc`s locally and propagates finalized `CommitQc` hints to siblings.
    pub async fn execute_quorum_lock(
        &self,
        req: &LockBatchRequest,
    ) -> Result<LockBatchResponse, NodeError> {
        let meta = self.engine.storage.get_cell_meta()?;
        let roster = self
            .engine
            .storage
            .get_roster(meta.active_roster_epoch)?
            .ok_or_else(|| NodeError::Internal("active roster missing".to_string()))?;

        let local_resp = self.engine.process_lock_batch(req, false)?;

        // Check if every item is already finalized with a CommitQc
        if local_resp
            .results
            .iter()
            .all(|r| matches!(r, BatchLockOutcome::CommitQc(_)))
        {
            return Ok(local_resp);
        }

        let n = roster.operators.len();
        let req_q = quorum_threshold(n)?;
        let lock_pubs = roster.lock_pubkeys();

        // Forward 1:1 unmodified LockBatchRequest bytes to all N - 1 siblings
        let raw_forward = req.to_bytes()?;
        let mut peer_futures = Vec::new();
        for op in &roster.operators {
            if op.lock_pub == self.engine.lock_pub {
                continue;
            }
            let transport = Arc::clone(&self.transport);
            let url = op.base_url.clone();
            let payload = raw_forward.clone();
            peer_futures.push(tokio::spawn(async move {
                (url.clone(), transport.post_lock(&url, payload).await)
            }));
        }

        let item_count = req.items.len();
        let expected_hashes: Vec<[u8; 32]> = req
            .items
            .iter()
            .map(|it| {
                it.lock_entry
                    .entry_hash()
                    .map_err(|e| NodeError::InvalidWireFormat(e.to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut receipts_per_item: Vec<Vec<HmnnShardReceipt>> = vec![Vec::new(); item_count];
        let mut finalized_qcs: Vec<Option<CommitQc>> = vec![None; item_count];
        let mut sibling_qcs_to_heal: Vec<CommitQc> = Vec::new();
        let mut fallback_conflict: Option<NodeError> = None;

        for (i, out) in local_resp.results.iter().enumerate() {
            match out {
                BatchLockOutcome::CommitQc(qc) => {
                    if qc.network_id == roster.network_id
                        && qc.epoch_id == roster.epoch_id
                        && qc.slot == req.items[i].lock_entry.slot
                        && qc.entry_hash == expected_hashes[i]
                    {
                        finalized_qcs[i] = Some(qc.clone());
                    }
                }
                BatchLockOutcome::Receipt(rec) => {
                    if rec.sig != [0u8; 64] {
                        receipts_per_item[i].push(rec.clone());
                    }
                }
            }
        }

        let mut last_peer_err: Option<NodeError> = None;
        for handle in peer_futures {
            let Ok((_url, res)) = handle.await else {
                continue;
            };
            match res {
                Ok(resp_bytes) => {
                    if let Ok(peer_resp) = LockBatchResponse::from_bytes(&resp_bytes) {
                        if peer_resp.results.len() == item_count {
                            for (i, outcome) in peer_resp.results.into_iter().enumerate() {
                                match outcome {
                                    BatchLockOutcome::CommitQc(qc) => {
                                        if qc.network_id == roster.network_id
                                            && qc.epoch_id == roster.epoch_id
                                            && qc.slot == req.items[i].lock_entry.slot
                                            && qc.entry_hash == expected_hashes[i]
                                            && qc.verify_with_lock_pubkeys(&lock_pubs).is_ok()
                                        {
                                            sibling_qcs_to_heal.push(qc.clone());
                                            finalized_qcs[i] = Some(qc);
                                        }
                                    }
                                    BatchLockOutcome::Receipt(rec) => {
                                        if rec.network_id == roster.network_id
                                            && rec.epoch_id == roster.epoch_id
                                            && rec.slot == req.items[i].lock_entry.slot
                                            && rec.entry_hash == expected_hashes[i]
                                        {
                                            if let Some(pk) =
                                                lock_pubs.get(usize::from(rec.operator_idx))
                                            {
                                                let revoked =
                                                    meta.hot_key_revocations.iter().any(|r| {
                                                        r.epoch_id == roster.epoch_id
                                                            && r.old_lock_pub == *pk
                                                    });
                                                if !revoked && rec.verify(pk).is_ok() {
                                                    receipts_per_item[i].push(rec);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Err(e @ NodeError::SlotConflict { .. }) => {
                    if fallback_conflict.is_none() {
                        fallback_conflict = Some(e);
                    }
                }
                Err(e) => {
                    last_peer_err = Some(e);
                }
            }
        }

        let mut final_results = Vec::with_capacity(item_count);
        let mut newly_finalized = Vec::new();
        for i in 0..item_count {
            if let Some(qc) = finalized_qcs[i].take() {
                final_results.push(BatchLockOutcome::CommitQc(qc));
                continue;
            }
            let expected_hash = expected_hashes[i];
            let mut by_op: HashMap<u16, HmnnShardReceipt> = HashMap::new();
            for rec in &receipts_per_item[i] {
                if rec.network_id != roster.network_id
                    || rec.epoch_id != roster.epoch_id
                    || rec.slot != req.items[i].lock_entry.slot
                    || rec.entry_hash != expected_hash
                {
                    continue;
                }
                by_op.entry(rec.operator_idx).or_insert_with(|| rec.clone());
            }
            if by_op.len() < req_q {
                if let Some(conflict) = fallback_conflict {
                    return Err(conflict);
                }
                return Err(last_peer_err.unwrap_or_else(|| {
                    NodeError::Internal(format!(
                        "quorum not reached for item {i}: {} < {req_q}",
                        by_op.len()
                    ))
                }));
            }
            let valid_recs: Vec<HmnnShardReceipt> = by_op.into_values().collect();
            let qc = CommitQc::from_receipts(&lock_pubs, &valid_recs)?;
            newly_finalized.push((i, qc.clone()));
            final_results.push(BatchLockOutcome::CommitQc(qc));
        }

        if !sibling_qcs_to_heal.is_empty() {
            let _ = self.engine.apply_commit_qcs(&sibling_qcs_to_heal);
        }

        if !newly_finalized.is_empty() {
            let qcs: Vec<CommitQc> = newly_finalized.iter().map(|(_, q)| q.clone()).collect();
            self.engine.apply_commit_qcs(&qcs)?;

            // Push CommitQc hints asynchronously to siblings so slots converge to Finalized
            let mut hint_items: Vec<LockBatchItem> = Vec::with_capacity(newly_finalized.len());
            for (idx, qc) in newly_finalized {
                let mut item = req.items[idx].clone();
                item.qc_hint = Some(qc);
                hint_items.push(item);
            }
            let hint_req = LockBatchRequest {
                version: 1,
                items: hint_items,
                stamp_attachment: req.stamp_attachment.clone(),
            };
            if let Ok(hint_bytes) = hint_req.to_bytes() {
                for op in &roster.operators {
                    if op.lock_pub == self.engine.lock_pub {
                        continue;
                    }
                    let transport = Arc::clone(&self.transport);
                    let url = op.base_url.clone();
                    let payload = hint_bytes.clone();
                    tokio::spawn(async move {
                        let _ = transport.post_lock(&url, payload).await;
                    });
                }
            }
        }

        Ok(LockBatchResponse {
            version: 1,
            epoch_id: roster.epoch_id,
            results: final_results,
        })
    }

    /// Runs catch-up / Shadow-Warm-Up (`SPEC.md` §7.2):
    /// 1. Checks VM-rollback stamps against `>= Q - 1` peers (`Self-Freeze` if rolled back!).
    /// 2. Pulls `GET /v1/sync/delta` pages from peers (bypassing GCRA rejections).
    /// 3. Flips `signing_ready = true` on exact zero-gap continuity if not frozen.
    pub async fn sync_catchup_and_warmup(&self) -> Result<bool, NodeError> {
        self.engine.enter_shadow_warmup();
        let meta = self.engine.storage.get_cell_meta()?;
        let roster = self
            .engine
            .storage
            .get_roster(meta.active_roster_epoch)?
            .ok_or_else(|| NodeError::Internal("active roster missing".to_string()))?;

        // Phase A: verify VM stamps and pull deltas from peers
        let local_pulse = self.engine.build_peer_pulse()?;
        let mut echoed_stamps = Vec::new();
        for op in &roster.operators {
            if op.lock_pub == self.engine.lock_pub {
                continue;
            }
            if let Ok(resp_pulse) = self.transport.post_pulse(&op.base_url, &local_pulse).await {
                for obs in &resp_pulse.observed_peer_stamps {
                    if obs.peer_lock_pub == self.engine.lock_pub {
                        echoed_stamps.push(obs.stamp.clone());
                    }
                }
                let _ = self
                    .engine
                    .handle_authenticated_peer_pulse(op.lock_pub, &resp_pulse);
            }
        }
        if self
            .engine
            .check_vm_rollback_against_peers(&echoed_stamps)?
        {
            return Ok(false); // Self-Freeze latched!
        }

        // Pull all available deltas from peers
        for op in &roster.operators {
            if op.lock_pub == self.engine.lock_pub {
                continue;
            }
            let mut since_seq = 0u64;
            loop {
                let Ok(bytes) = self.transport.get_delta(&op.base_url, since_seq, 500).await else {
                    break;
                };
                let Ok(page) = DeltaPageResponse::from_bytes(&bytes) else {
                    break;
                };
                if !page.records.is_empty() {
                    self.engine.apply_delta_page(&page)?;
                }
                if !page.has_more || page.next_since_seq <= since_seq {
                    break;
                }
                since_seq = page.next_since_seq;
            }
        }

        // Phase C: Activate signing if not Self-Frozen
        let updated_meta = self.engine.storage.get_cell_meta()?;
        if !updated_meta.self_freeze {
            self.engine.finish_shadow_warmup();
            return Ok(true);
        }
        Ok(false)
    }

    /// Executes 3-step `EpochFrozenSnapshot(E)` across the cell:
    /// Step 1 cutover -> Step 2 delta sync + `Heal-Before-Sign` -> Step 3 256-bucket digest + quorum sigs.
    pub async fn run_epoch_snapshot_round(
        &self,
        peers: &[Arc<RelayCoordinator>],
    ) -> Result<u32, NodeError> {
        let frozen_epoch = self.engine.begin_epoch_freeze()?;
        for p in peers {
            if p.engine.storage.get_cell_meta()?.active_snapshot_epoch <= frozen_epoch {
                let _ = p.engine.begin_epoch_freeze()?;
            }
        }
        // Step 2: Delta reconciliation across all peers
        let _ = self.sync_catchup_and_warmup().await?;
        for p in peers {
            let _ = p.sync_catchup_and_warmup().await?;
        }
        // Step 3: Sign snapshot_root & exchange via pulse
        let (_snap, my_partial) = self.engine.sign_frozen_snapshot(frozen_epoch)?;
        let mut all_partials = vec![my_partial];
        for p in peers {
            let (_psnap, pp) = p.engine.sign_frozen_snapshot(frozen_epoch)?;
            all_partials.push(pp);
        }
        for partial in all_partials {
            let mut pulse = self.engine.build_peer_pulse()?;
            pulse.snapshot_partial = Some(partial.clone());
            let _ = self.engine.handle_peer_pulse(&pulse)?;
            for p in peers {
                let _ = p.engine.handle_peer_pulse(&pulse)?;
            }
        }
        Ok(frozen_epoch)
    }
}

/// Helper verifying `HmnnEquivocationProof` detection if a peer submits two conflicting receipts.
pub fn detect_equivocation_between(
    a: &HmnnShardReceipt,
    b: &HmnnShardReceipt,
    lock_pub: [u8; 32],
) -> Option<HmnnEquivocationProof> {
    HmnnEquivocationProof::from_receipts(a, b, lock_pub).ok()
}

/// Helper verifying `SnapshotPageResponse` decoding.
pub fn decode_snapshot_page(bytes: &[u8]) -> Result<SnapshotPageResponse, NodeError> {
    Ok(SnapshotPageResponse::from_bytes(bytes)?)
}
