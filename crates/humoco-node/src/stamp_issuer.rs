//! Separate Home-Cell Blind Stamp Issuing Server (`POST /v1/stamp/challenge` + `POST /v1/stamp/issue`, `SPEC.md` §6.5).
//!
//! Strictly decoupled from blind notary lock kernels (`0` user accounts on notary nodes).

use crate::clock::Clock;
use axum::{extract::State, http::StatusCode, response::IntoResponse, routing::post, Json, Router};
use curve25519_dalek::scalar::Scalar;
use humoco_proto::hmnn::{
    derive_tweaked_secret, is_valid_stamp_epoch_month, issuer_sign_blinded_clause,
    issuer_start_blind_session, parse_purpose_and_weight, BlindedClauseRequest, DelegationCert,
    HmnnErrorBody, IssuerSessionNonces, StampChallengeRequest, StampChallengeResponse,
    StampIssueRequest, StampIssueResponse,
};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;

const MAX_CHALLENGE_SESSIONS: usize = 4_096;
const MAX_SESSIONS_PER_TOKEN: usize = 16;

struct StoredChallengeSession {
    created_at_secs: u64,
    auth_token: String,
    nonces: IssuerSessionNonces,
}

/// Decoupled home-cell Typ A/B/C blind stamp issuer holding `server_base_sk` and `DelegationCert`.
pub struct StampIssuerService {
    server_base_sk: Scalar,
    cert: DelegationCert,
    clock: Arc<dyn Clock>,
    /// Member/prepaid token balances (`auth_token -> remaining_units`).
    token_quotas: Mutex<HashMap<String, u64>>,
    /// Short-lived (`60s`) single-use 4-clause blind signing sessions.
    sessions: Mutex<HashMap<[u8; 16], StoredChallengeSession>>,
}

impl StampIssuerService {
    /// Creates a new decoupled stamp issuer service.
    pub fn new(
        server_base_sk: Scalar,
        cert: DelegationCert,
        clock: Arc<dyn Clock>,
        initial_tokens: HashMap<String, u64>,
    ) -> Self {
        Self {
            server_base_sk,
            cert,
            clock,
            token_quotas: Mutex::new(initial_tokens),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Returns a clone of the active `DelegationCert`.
    pub fn delegation_cert(&self) -> &DelegationCert {
        &self.cert
    }

    /// Credits/adds an auth token quota.
    pub fn set_token_quota(&self, token: String, units: u64) {
        self.token_quotas.lock().insert(token, units);
    }

    /// Round 1: issues 4 commitment points and a single-use `session_id`.
    pub fn handle_challenge(
        &self,
        req: StampChallengeRequest,
    ) -> Result<StampChallengeResponse, (StatusCode, HmnnErrorBody)> {
        let now = self.clock.now_utc_secs();
        let purpose = parse_purpose_and_weight(req.purpose, req.weight_class).map_err(|e| {
            err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_stamp",
                e.to_string(),
            )
        })?;
        if req.epoch_month < self.cert.valid_from_month
            || req.epoch_month > self.cert.valid_until_month
            || !is_valid_stamp_epoch_month(req.epoch_month, now)
        {
            return Err(err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_stamp",
                "epoch_month outside DelegationCert or grace window",
            ));
        }

        let has_balance = self
            .token_quotas
            .lock()
            .get(&req.auth_token)
            .copied()
            .unwrap_or(0)
            >= u64::from(req.weight_class);
        if !has_balance {
            return Err(err(
                StatusCode::PAYMENT_REQUIRED,
                "insufficient_token_quota",
                "auth_token lacks required stamp quota",
            ));
        }

        let mut rng = rand::thread_rng();
        let (commitments, nonces) =
            issuer_start_blind_session(&mut rng, purpose, req.epoch_month, req.weight_class);
        let cert_hex = hex::encode(self.cert.to_bytes().map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                e.to_string(),
            )
        })?);

        let mut sessions = self.sessions.lock();
        sessions.retain(|_, s| now.saturating_sub(s.created_at_secs) <= 60);
        let token_sessions = sessions
            .values()
            .filter(|s| s.auth_token == req.auth_token)
            .count();
        if sessions.len() >= MAX_CHALLENGE_SESSIONS || token_sessions >= MAX_SESSIONS_PER_TOKEN {
            return Err(err(
                StatusCode::TOO_MANY_REQUESTS,
                "quota_exhausted",
                "too many active blind stamp challenge sessions",
            ));
        }
        sessions.insert(
            commitments.session_id,
            StoredChallengeSession {
                created_at_secs: now,
                auth_token: req.auth_token,
                nonces,
            },
        );

        Ok(StampChallengeResponse {
            session_id: hex::encode(commitments.session_id),
            commitments: commitments.commitments.map(hex::encode),
            delegation_cert: cert_hex,
        })
    }

    /// Round 2 (`POST /v1/stamp/issue`): consumes the single-use session, debits quota,
    /// and returns `(delegation_cert, blind_sig)` without seeing `target_cell_id` or `anchor_id`.
    pub fn handle_issue(
        &self,
        req: StampIssueRequest,
    ) -> Result<StampIssueResponse, (StatusCode, HmnnErrorBody)> {
        let now = self.clock.now_utc_secs();
        let purpose = parse_purpose_and_weight(req.purpose, req.weight_class).map_err(|e| {
            err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_stamp",
                e.to_string(),
            )
        })?;
        let raw_blind = hex::decode(&req.blinded_msg).map_err(|_| {
            err(
                StatusCode::BAD_REQUEST,
                "invalid_wire_format",
                "invalid blinded_msg hex",
            )
        })?;
        let blind_req = BlindedClauseRequest::from_bytes(&raw_blind).map_err(|e| {
            err(
                StatusCode::BAD_REQUEST,
                "invalid_wire_format",
                e.to_string(),
            )
        })?;

        let session = {
            let mut sessions = self.sessions.lock();
            sessions.retain(|_, s| now.saturating_sub(s.created_at_secs) <= 60);
            sessions.remove(&blind_req.session_id)
        }
        .ok_or_else(|| {
            err(
                StatusCode::UNAUTHORIZED,
                "invalid_session",
                "missing or expired blind stamp session",
            )
        })?;

        if session.auth_token != req.auth_token
            || session.nonces.purpose != purpose
            || session.nonces.epoch_month != req.epoch_month
            || session.nonces.weight_class != req.weight_class
        {
            return Err(err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "session_attribute_mismatch",
                "session attributes do not match /v1/stamp/challenge",
            ));
        }

        {
            let mut quotas = self.token_quotas.lock();
            let bal = quotas.get_mut(&req.auth_token).ok_or_else(|| {
                err(
                    StatusCode::PAYMENT_REQUIRED,
                    "insufficient_token_quota",
                    "unknown auth_token",
                )
            })?;
            let cost = u64::from(req.weight_class);
            if *bal < cost {
                return Err(err(
                    StatusCode::PAYMENT_REQUIRED,
                    "insufficient_token_quota",
                    "auth_token lacks required stamp quota",
                ));
            }
            *bal -= cost;
        }

        let x_attr = derive_tweaked_secret(
            &self.server_base_sk,
            purpose,
            req.epoch_month,
            req.weight_class,
        );
        let mut rng = rand::thread_rng();
        let resp = issuer_sign_blinded_clause(&mut rng, session.nonces, &x_attr, &blind_req)
            .map_err(|e| {
                err(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_stamp",
                    e.to_string(),
                )
            })?;

        let cert_hex = hex::encode(self.cert.to_bytes().map_err(|e| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                e.to_string(),
            )
        })?);
        Ok(StampIssueResponse {
            delegation_cert: cert_hex,
            blind_sig: hex::encode(resp.to_bytes()),
        })
    }
}

fn err(status: StatusCode, code: &str, message: impl Into<String>) -> (StatusCode, HmnnErrorBody) {
    (
        status,
        HmnnErrorBody {
            error: code.to_string(),
            message: message.into(),
            retry_after: None,
            min_entry_hex: None,
            max_entry_hex: None,
        },
    )
}

/// Builds the standalone `axum::Router` for a home-cell stamp issuer (`POST /v1/stamp/challenge` & `/v1/stamp/issue`).
pub fn build_stamp_issuer_router(service: Arc<StampIssuerService>) -> Router {
    Router::new()
        .route("/v1/stamp/challenge", post(post_stamp_challenge))
        .route("/v1/stamp/issue", post(post_stamp_issue))
        .with_state(service)
}

async fn post_stamp_challenge(
    State(svc): State<Arc<StampIssuerService>>,
    Json(req): Json<StampChallengeRequest>,
) -> impl IntoResponse {
    match svc.handle_challenge(req) {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err((status, body)) => (status, Json(body)).into_response(),
    }
}

async fn post_stamp_issue(
    State(svc): State<Arc<StampIssuerService>>,
    Json(req): Json<StampIssueRequest>,
) -> impl IntoResponse {
    match svc.handle_issue(req) {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err((status, body)) => (status, Json(body)).into_response(),
    }
}
