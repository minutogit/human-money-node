//! Blind `cell_stamp`, `141B DelegationCert`, Ristretto255 attribute key-tweaking,
//! and ROS-safe 4-clause Blind Schnorr signatures (`SPEC.md` §5.2).

use crate::allowance::is_valid_stamp_epoch_month;
use crate::codec::{Reader, Writer};
use crate::constants::{
    BLIND_SCHNORR_STAMP_LEN, CREATE_WEIGHT_CLASSES, DELEGATION_CERT_LEN, HMNN_BUNDLE_ROOT_V1_DOMAIN,
    HMNN_CBS_CHAL_V1_DOMAIN, HMNN_CERT_V1_DOMAIN, HMNN_STAMP_MSG_V1_DOMAIN,
    HMNN_STAMP_TWEAK_V1_DOMAIN, MAX_BATCH_ENTRIES, MAX_SERVER_SHARE_BPS, POSTAGE_WEIGHT_CLASSES,
};
use crate::error::HmnnWireError;
use crate::governance::{AlliedCellEntry, CellStatus};
use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT,
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::IsIdentity,
};
use ed25519_dalek::{Signer, SigningKey};
use humoco_proto::{serde_hex_32, serde_hex_64, verify_ed25519_strict};
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

/// Blind stamp purpose (`SPEC.md` §5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum StampPurpose {
    /// Postage for `depth >= 1` entries with `branch_allowance == 0` (`4/16/64/128`, any `ACTIVE` allied cell).
    Postage = 0,
    /// Creation stamp for `depth == 0` (`128/256/512/1024`, home cell ONLY).
    Create = 1,
}

impl StampPurpose {
    /// Decodes a canonical `u8` stamp purpose (`0` or `1`).
    pub fn from_u8(v: u8) -> Result<Self, HmnnWireError> {
        match v {
            0 => Ok(Self::Postage),
            1 => Ok(Self::Create),
            other => Err(HmnnWireError::InvalidTag(other)),
        }
    }

    /// Validates whether `weight_class` is allowed for this purpose.
    pub fn is_valid_weight_class(self, weight_class: u16) -> bool {
        match self {
            Self::Postage => POSTAGE_WEIGHT_CLASSES.contains(&weight_class),
            Self::Create => CREATE_WEIGHT_CLASSES.contains(&weight_class),
        }
    }
}

/// Fixed 141-byte packed delegation certificate authorizing an issuing server's Ristretto255 base key (`SPEC.md` §5.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationCert {
    /// Certificate version (`1`).
    pub version: u8,
    /// Home cell `network_id`.
    #[serde(with = "serde_hex_32")]
    pub issuer_cell_id: [u8; 32],
    /// Issuing server ID within the home cell.
    pub server_id: u16,
    /// Monotonic cert sequence (`>= AlliedCellEntry.min_cert_seq`).
    pub cert_seq: u32,
    /// Inclusive start month `(year - 2020) * 12 + (month - 1)`.
    pub valid_from_month: u16,
    /// Inclusive end month (`valid_from_month <= valid_until_month`).
    pub valid_until_month: u16,
    /// Max share of `Q_cell_day` in basis points (`1..=2500` = `<= 25%`).
    pub server_share_bps: u16,
    /// Compressed Ristretto255 base public key `P` (`32B`).
    #[serde(with = "serde_hex_32")]
    pub server_base_pub: [u8; 32],
    /// Ed25519 signature by `root_stamp_sk` over `SHA-256(b"HUMOCO_CERT_V1" || bytes[0..77])`.
    #[serde(with = "serde_hex_64")]
    pub root_sig: [u8; 64],
}

impl DelegationCert {
    /// Validates structural fields of the certificate without checking `root_sig`.
    pub fn validate_fields(&self) -> Result<(), HmnnWireError> {
        if self.version != 1 {
            return Err(HmnnWireError::UnsupportedVersion(u16::from(self.version)));
        }
        if self.valid_from_month > self.valid_until_month {
            return Err(HmnnWireError::InvalidStamp(
                "DelegationCert valid_from_month > valid_until_month",
            ));
        }
        if self.server_share_bps == 0 || self.server_share_bps > MAX_SERVER_SHARE_BPS {
            return Err(HmnnWireError::InvalidStamp(
                "DelegationCert server_share_bps must be in 1..=2500",
            ));
        }
        decompress_non_identity_ristretto(&self.server_base_pub)?;
        Ok(())
    }

    /// Encodes the 77-byte unsigned prefix (`bytes[0..77]`).
    pub fn body_bytes(&self) -> Result<[u8; 77], HmnnWireError> {
        self.validate_fields()?;
        let mut out = [0u8; 77];
        out[0] = self.version;
        out[1..33].copy_from_slice(&self.issuer_cell_id);
        out[33..35].copy_from_slice(&self.server_id.to_le_bytes());
        out[35..39].copy_from_slice(&self.cert_seq.to_le_bytes());
        out[39..41].copy_from_slice(&self.valid_from_month.to_le_bytes());
        out[41..43].copy_from_slice(&self.valid_until_month.to_le_bytes());
        out[43..45].copy_from_slice(&self.server_share_bps.to_le_bytes());
        out[45..77].copy_from_slice(&self.server_base_pub);
        Ok(out)
    }

    /// Computes `SHA-256(b"HUMOCO_CERT_V1" || bytes[0..77])`.
    pub fn digest(&self) -> Result<[u8; 32], HmnnWireError> {
        let body = self.body_bytes()?;
        let mut hasher = Sha256::new();
        hasher.update(HMNN_CERT_V1_DOMAIN);
        hasher.update(body);
        Ok(hasher.finalize().into())
    }

    /// Signs a new `DelegationCert` with the home cell's cold `root_stamp_sk`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        issuer_cell_id: [u8; 32],
        server_id: u16,
        cert_seq: u32,
        valid_from_month: u16,
        valid_until_month: u16,
        server_share_bps: u16,
        server_base_pub: [u8; 32],
        root_stamp_sk: &SigningKey,
    ) -> Result<Self, HmnnWireError> {
        let mut cert = Self {
            version: 1,
            issuer_cell_id,
            server_id,
            cert_seq,
            valid_from_month,
            valid_until_month,
            server_share_bps,
            server_base_pub,
            root_sig: [0u8; 64],
        };
        let d = cert.digest()?;
        cert.root_sig = root_stamp_sk.sign(&d).to_bytes();
        Ok(cert)
    }

    /// Verifies `root_sig` strictly against `root_stamp_pub`.
    pub fn verify_with_root_key(&self, root_stamp_pub: &[u8; 32]) -> Result<(), HmnnWireError> {
        let d = self.digest()?;
        if !verify_ed25519_strict(root_stamp_pub, &d, &self.root_sig) {
            return Err(HmnnWireError::InvalidSignature);
        }
        Ok(())
    }

    /// Encodes the exact 141-byte packed format.
    pub fn to_bytes(&self) -> Result<[u8; DELEGATION_CERT_LEN], HmnnWireError> {
        let body = self.body_bytes()?;
        let mut out = [0u8; DELEGATION_CERT_LEN];
        out[0..77].copy_from_slice(&body);
        out[77..141].copy_from_slice(&self.root_sig);
        Ok(out)
    }

    /// Strictly decodes 141 bytes into `DelegationCert`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HmnnWireError> {
        if bytes.len() != DELEGATION_CERT_LEN {
            return Err(HmnnWireError::InvalidStamp(
                "DelegationCert must be 141 bytes",
            ));
        }
        let version = bytes[0];
        let mut issuer_cell_id = [0u8; 32];
        issuer_cell_id.copy_from_slice(&bytes[1..33]);
        let server_id = u16::from_le_bytes([bytes[33], bytes[34]]);
        let cert_seq = u32::from_le_bytes([bytes[35], bytes[36], bytes[37], bytes[38]]);
        let valid_from_month = u16::from_le_bytes([bytes[39], bytes[40]]);
        let valid_until_month = u16::from_le_bytes([bytes[41], bytes[42]]);
        let server_share_bps = u16::from_le_bytes([bytes[43], bytes[44]]);
        let mut server_base_pub = [0u8; 32];
        server_base_pub.copy_from_slice(&bytes[45..77]);
        let mut root_sig = [0u8; 64];
        root_sig.copy_from_slice(&bytes[77..141]);
        let cert = Self {
            version,
            issuer_cell_id,
            server_id,
            cert_seq,
            valid_from_month,
            valid_until_month,
            server_share_bps,
            server_base_pub,
            root_sig,
        };
        cert.validate_fields()?;
        Ok(cert)
    }
}

fn decompress_non_identity_ristretto(bytes: &[u8; 32]) -> Result<RistrettoPoint, HmnnWireError> {
    let pt = CompressedRistretto::from_slice(bytes)
        .map_err(|_| HmnnWireError::InvalidStamp("invalid Ristretto255 encoding"))?
        .decompress()
        .ok_or(HmnnWireError::InvalidStamp(
            "invalid Ristretto255 point decompression",
        ))?;
    if pt.is_identity() {
        return Err(HmnnWireError::InvalidStamp(
            "Ristretto255 identity point forbidden",
        ));
    }
    Ok(pt)
}

fn hash_to_scalar_512(parts: &[&[u8]]) -> Scalar {
    let mut hasher = Sha512::new();
    for p in parts {
        hasher.update(p);
    }
    let wide: [u8; 64] = hasher.finalize().into();
    Scalar::from_bytes_mod_order_wide(&wide)
}

fn random_nonzero_scalar<R: RngCore + CryptoRng>(rng: &mut R) -> Scalar {
    loop {
        let mut wide = [0u8; 64];
        rng.fill_bytes(&mut wide);
        let s = Scalar::from_bytes_mod_order_wide(&wide);
        if s != Scalar::ZERO {
            return s;
        }
    }
}

/// Computes deterministic Ristretto255 attribute key tweak (`SPEC.md` §5.2):
/// `t = HashToScalar(b"HUMOCO_STAMP_TWEAK_V1" || server_base_pub || purpose || epoch_month_le || weight_class_le)`.
pub fn compute_stamp_tweak(
    server_base_pub: &[u8; 32],
    purpose: StampPurpose,
    epoch_month: u16,
    weight_class: u16,
) -> Scalar {
    let p_byte = [purpose as u8];
    let em = epoch_month.to_le_bytes();
    let wc = weight_class.to_le_bytes();
    hash_to_scalar_512(&[
        HMNN_STAMP_TWEAK_V1_DOMAIN,
        server_base_pub,
        &p_byte,
        &em,
        &wc,
    ])
}

/// Derives the attribute-tweaked public key `P_attr = P + t * G` offline in `~20 µs`.
pub fn derive_tweaked_pubkey(
    server_base_pub: &[u8; 32],
    purpose: StampPurpose,
    epoch_month: u16,
    weight_class: u16,
) -> Result<RistrettoPoint, HmnnWireError> {
    let base = decompress_non_identity_ristretto(server_base_pub)?;
    let t = compute_stamp_tweak(server_base_pub, purpose, epoch_month, weight_class);
    let p_attr = base + t * RISTRETTO_BASEPOINT_POINT;
    if p_attr.is_identity() {
        return Err(HmnnWireError::InvalidStamp(
            "tweaked public key collapsed to identity",
        ));
    }
    Ok(p_attr)
}

/// Derives the attribute-tweaked secret scalar `x_attr = x + t (mod l)` for an issuing server.
pub fn derive_tweaked_secret(
    server_base_sk: &Scalar,
    purpose: StampPurpose,
    epoch_month: u16,
    weight_class: u16,
) -> Scalar {
    let base_pub = (server_base_sk * RISTRETTO_BASEPOINT_POINT)
        .compress()
        .to_bytes();
    let t = compute_stamp_tweak(&base_pub, purpose, epoch_month, weight_class);
    server_base_sk + t
}

/// Computes `bundle_root` over `1..=32` batch items in exact transmission order (`SPEC.md` §5.2).
///
/// For `depth == 0`, pass `Some(initial_allowance)` so `item_hash_i = SHA-256(entry_hash_i || initial_allowance_i)`.
/// For `depth >= 1`, pass `None` so `item_hash_i = entry_hash_i`.
pub fn compute_bundle_root(items: &[([u8; 32], Option<u8>)]) -> Result<[u8; 32], HmnnWireError> {
    if items.is_empty() || items.len() > MAX_BATCH_ENTRIES {
        return Err(HmnnWireError::InvalidBatch(
            "bundle_root requires 1..=32 items",
        ));
    }
    let mut hasher = Sha256::new();
    hasher.update(HMNN_BUNDLE_ROOT_V1_DOMAIN);
    hasher.update([items.len() as u8]);
    for &(entry_hash, init_allowance) in items {
        let item_hash = match init_allowance {
            Some(allow) => {
                let mut h = Sha256::new();
                h.update(entry_hash);
                h.update([allow]);
                let out: [u8; 32] = h.finalize().into();
                out
            }
            None => entry_hash,
        };
        hasher.update(item_hash);
    }
    Ok(hasher.finalize().into())
}

/// Computes the blind stamp message `H` (`SPEC.md` §5.2):
/// `SHA-256(b"HUMOCO_STAMP_MSG_V1" || target_cell_id || bundle_root || purpose || epoch_month_le || weight_class_le)`.
pub fn compute_stamp_message(
    target_cell_id: &[u8; 32],
    bundle_root: &[u8; 32],
    purpose: StampPurpose,
    epoch_month: u16,
    weight_class: u16,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(HMNN_STAMP_MSG_V1_DOMAIN);
    hasher.update(target_cell_id);
    hasher.update(bundle_root);
    hasher.update([purpose as u8]);
    hasher.update(epoch_month.to_le_bytes());
    hasher.update(weight_class.to_le_bytes());
    hasher.finalize().into()
}

/// Computes the 4-clause Blind Schnorr challenge scalar `c' = H_scalar("HUMOCO_CBS_CHAL_V1" || P_attr || R' || salt || msg_h)`.
fn cbs_challenge_scalar(
    p_attr_bytes: &[u8; 32],
    r_prime_bytes: &[u8; 32],
    salt: &[u8; 32],
    msg_h: &[u8; 32],
) -> Scalar {
    hash_to_scalar_512(&[
        HMNN_CBS_CHAL_V1_DOMAIN,
        p_attr_bytes,
        r_prime_bytes,
        salt,
        msg_h,
    ])
}

/// Server-side Round-1 commitment set for ROS-safe 4-clause Blind Schnorr.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClauseCommitmentSet {
    /// Random single-use session identifier.
    pub session_id: [u8; 16],
    /// Four compressed Ristretto255 commitment points `R_0..R_3`.
    pub commitments: [[u8; 32]; 4],
}

/// Server-side secret nonces retained briefly until `POST /v1/stamp/issue` consumes the session.
#[derive(Clone, Debug)]
pub struct IssuerSessionNonces {
    /// Attribute-bound purpose.
    pub purpose: StampPurpose,
    /// Attribute-bound UTC `epoch_month`.
    pub epoch_month: u16,
    /// Attribute-bound weight class.
    pub weight_class: u16,
    /// Four secret nonces `k_0..k_3`.
    pub nonces: [Scalar; 4],
}

/// Client-side Round-1 request sent to `POST /v1/stamp/issue`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindedClauseRequest {
    /// Session identifier from `ClauseCommitmentSet`.
    pub session_id: [u8; 16],
    /// Four blinded challenge scalars `c_0..c_3` (`32B` each).
    pub challenges: [[u8; 32]; 4],
}

impl BlindedClauseRequest {
    /// Encodes `16 + 128 = 144` bytes.
    pub fn to_bytes(&self) -> [u8; 144] {
        let mut out = [0u8; 144];
        out[0..16].copy_from_slice(&self.session_id);
        for (i, c) in self.challenges.iter().enumerate() {
            out[16 + i * 32..16 + (i + 1) * 32].copy_from_slice(c);
        }
        out
    }

    /// Decodes `144` bytes into `BlindedClauseRequest`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HmnnWireError> {
        if bytes.len() != 144 {
            return Err(HmnnWireError::InvalidStamp(
                "BlindedClauseRequest must be 144 bytes",
            ));
        }
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&bytes[0..16]);
        let mut challenges = [[0u8; 32]; 4];
        for (i, c) in challenges.iter_mut().enumerate() {
            c.copy_from_slice(&bytes[16 + i * 32..16 + (i + 1) * 32]);
        }
        Ok(Self {
            session_id,
            challenges,
        })
    }
}

/// Server-side Round-2 blind signature response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindedClauseResponse {
    /// Server-chosen random clause index `0..4`.
    pub clause_idx: u8,
    /// Blind Schnorr response scalar `s_b = k_b + c_b * x_attr (mod l)`.
    pub response_s: [u8; 32],
}

impl BlindedClauseResponse {
    /// Encodes `1 + 32 = 33` bytes.
    pub fn to_bytes(&self) -> [u8; 33] {
        let mut out = [0u8; 33];
        out[0] = self.clause_idx;
        out[1..33].copy_from_slice(&self.response_s);
        out
    }

    /// Decodes `33` bytes into `BlindedClauseResponse`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HmnnWireError> {
        if bytes.len() != 33 {
            return Err(HmnnWireError::InvalidStamp(
                "BlindedClauseResponse must be 33 bytes",
            ));
        }
        if bytes[0] >= 4 {
            return Err(HmnnWireError::InvalidStamp("clause_idx must be 0..4"));
        }
        let mut response_s = [0u8; 32];
        response_s.copy_from_slice(&bytes[1..33]);
        Ok(Self {
            clause_idx: bytes[0],
            response_s,
        })
    }
}

/// Client blinding state kept in memory during the 1-step stamp exchange.
#[derive(Clone, Debug)]
pub struct BlindSigningState {
    alphas: [Scalar; 4],
    r_primes: [[u8; 32]; 4],
    salts: [[u8; 32]; 4],
    p_attr: RistrettoPoint,
    msg_h: [u8; 32],
}

/// Generates server-side 4-clause commitments and secret nonces.
pub fn issuer_start_blind_session<R: RngCore + CryptoRng>(
    rng: &mut R,
    purpose: StampPurpose,
    epoch_month: u16,
    weight_class: u16,
) -> (ClauseCommitmentSet, IssuerSessionNonces) {
    let mut session_id = [0u8; 16];
    rng.fill_bytes(&mut session_id);
    let mut nonces = [Scalar::ZERO; 4];
    let mut commitments = [[0u8; 32]; 4];
    for i in 0..4 {
        let k = random_nonzero_scalar(rng);
        nonces[i] = k;
        commitments[i] = (k * RISTRETTO_BASEPOINT_POINT).compress().to_bytes();
    }
    (
        ClauseCommitmentSet {
            session_id,
            commitments,
        },
        IssuerSessionNonces {
            purpose,
            epoch_month,
            weight_class,
            nonces,
        },
    )
}

/// Client-side blinding step producing `(BlindedClauseRequest, BlindSigningState)`.
pub fn client_blind_message<R: RngCore + CryptoRng>(
    rng: &mut R,
    commitment_set: &ClauseCommitmentSet,
    p_attr: RistrettoPoint,
    msg_h: [u8; 32],
) -> Result<(BlindedClauseRequest, BlindSigningState), HmnnWireError> {
    if p_attr.is_identity() {
        return Err(HmnnWireError::InvalidStamp("p_attr must not be identity"));
    }
    let p_attr_bytes = p_attr.compress().to_bytes();
    let mut alphas = [Scalar::ZERO; 4];
    let mut r_primes = [[0u8; 32]; 4];
    let mut salts = [[0u8; 32]; 4];
    let mut challenges = [[0u8; 32]; 4];

    for i in 0..4 {
        let r_srv = decompress_non_identity_ristretto(&commitment_set.commitments[i])?;
        loop {
            let alpha = random_nonzero_scalar(rng);
            let beta = random_nonzero_scalar(rng);
            let r_prime = r_srv + alpha * RISTRETTO_BASEPOINT_POINT + beta * p_attr;
            if r_prime.is_identity() {
                continue;
            }
            let r_prime_bytes = r_prime.compress().to_bytes();
            let mut salt = [0u8; 32];
            rng.fill_bytes(&mut salt);
            let c_prime = cbs_challenge_scalar(&p_attr_bytes, &r_prime_bytes, &salt, &msg_h);
            let c_blind = c_prime + beta;
            alphas[i] = alpha;
            r_primes[i] = r_prime_bytes;
            salts[i] = salt;
            challenges[i] = c_blind.to_bytes();
            break;
        }
    }

    Ok((
        BlindedClauseRequest {
            session_id: commitment_set.session_id,
            challenges,
        },
        BlindSigningState {
            alphas,
            r_primes,
            salts,
            p_attr,
            msg_h,
        },
    ))
}

/// Server-side blind signature step choosing a fresh random clause `b <- {0..4}`.
pub fn issuer_sign_blinded_clause<R: RngCore + CryptoRng>(
    rng: &mut R,
    session: IssuerSessionNonces,
    x_attr: &Scalar,
    req: &BlindedClauseRequest,
) -> Result<BlindedClauseResponse, HmnnWireError> {
    let b = (rng.next_u32() % 4) as usize;
    let c_opt: Option<Scalar> = Scalar::from_canonical_bytes(req.challenges[b]).into();
    let c_b = c_opt.ok_or(HmnnWireError::InvalidStamp(
        "non-canonical blinded challenge scalar",
    ))?;
    let s_b = session.nonces[b] + c_b * x_attr;
    Ok(BlindedClauseResponse {
        clause_idx: b as u8,
        response_s: s_b.to_bytes(),
    })
}

/// Client-side unblinding producing the 96-byte `cell_stamp` (`R' [32B] || s' [32B] || salt [32B]`).
pub fn client_unblind_stamp(
    state: &BlindSigningState,
    resp: &BlindedClauseResponse,
) -> Result<Vec<u8>, HmnnWireError> {
    let b = usize::from(resp.clause_idx);
    if b >= 4 {
        return Err(HmnnWireError::InvalidStamp("invalid clause_idx"));
    }
    let s_opt: Option<Scalar> = Scalar::from_canonical_bytes(resp.response_s).into();
    let s_b = s_opt.ok_or(HmnnWireError::InvalidStamp(
        "non-canonical blind response scalar",
    ))?;
    let s_prime = s_b + state.alphas[b];
    let mut stamp = Vec::with_capacity(BLIND_SCHNORR_STAMP_LEN);
    stamp.extend_from_slice(&state.r_primes[b]);
    stamp.extend_from_slice(&s_prime.to_bytes());
    stamp.extend_from_slice(&state.salts[b]);
    verify_cell_stamp(state.p_attr, &state.msg_h, &stamp)?;
    Ok(stamp)
}

/// Verifies a 96-byte ROS-safe 4-clause Blind Schnorr `cell_stamp` against `p_attr` and `msg_h`.
pub fn verify_cell_stamp(
    p_attr: RistrettoPoint,
    msg_h: &[u8; 32],
    stamp_bytes: &[u8],
) -> Result<(), HmnnWireError> {
    if stamp_bytes.len() != BLIND_SCHNORR_STAMP_LEN {
        return Err(HmnnWireError::InvalidStamp(
            "cell_stamp must be 96 bytes (ROS-safe Blind Schnorr)",
        ));
    }
    if p_attr.is_identity() {
        return Err(HmnnWireError::InvalidStamp("p_attr must not be identity"));
    }
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&stamp_bytes[0..32]);
    let r_prime = decompress_non_identity_ristretto(&r_bytes)?;

    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&stamp_bytes[32..64]);
    let s_opt: Option<Scalar> = Scalar::from_canonical_bytes(s_bytes).into();
    let s_prime = s_opt.ok_or(HmnnWireError::InvalidStamp("non-canonical stamp scalar s'"))?;

    let mut salt = [0u8; 32];
    salt.copy_from_slice(&stamp_bytes[64..96]);

    let p_attr_bytes = p_attr.compress().to_bytes();
    let c_prime = cbs_challenge_scalar(&p_attr_bytes, &r_bytes, &salt, msg_h);
    let check_r = RistrettoPoint::vartime_double_scalar_mul_basepoint(&(-c_prime), &p_attr, &s_prime);
    if check_r != r_prime {
        return Err(HmnnWireError::InvalidStamp(
            "blind cell_stamp signature verification failed",
        ));
    }
    Ok(())
}

/// Bundle-level blind stamp attachment (`SPEC.md` §5.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StampAttachment {
    /// `0 = POSTAGE` or `1 = CREATE`.
    pub purpose: StampPurpose,
    /// Encoded `(year - 2020) * 12 + (month - 1)`.
    pub epoch_month: u16,
    /// `POSTAGE`: `{4, 16, 64, 128}`; `CREATE`: `{128, 256, 512, 1024}`.
    pub weight_class: u16,
    /// 141-byte `DelegationCert` from the home cell.
    pub cert: DelegationCert,
    /// `96`-byte ROS-safe Blind Schnorr signature over `H` (`96..=256B` wire bound).
    pub cell_stamp: Vec<u8>,
}

impl StampAttachment {
    /// Encodes `StampAttachment` into `writer`.
    pub fn encode_into(&self, writer: &mut Writer) -> Result<(), HmnnWireError> {
        if !self.purpose.is_valid_weight_class(self.weight_class) {
            return Err(HmnnWireError::InvalidStamp(
                "weight_class invalid for StampPurpose",
            ));
        }
        if self.cell_stamp.len() != BLIND_SCHNORR_STAMP_LEN {
            return Err(HmnnWireError::InvalidStamp(
                "cell_stamp must be 96 bytes",
            ));
        }
        writer.write_u8(self.purpose as u8);
        writer.write_u16(self.epoch_month);
        writer.write_u16(self.weight_class);
        writer.write_fixed(&self.cert.to_bytes()?);
        writer.write_bytes_u16(&self.cell_stamp)?;
        Ok(())
    }

    /// Decodes `StampAttachment` from `reader`.
    pub fn decode_from(reader: &mut Reader<'_>) -> Result<Self, HmnnWireError> {
        let purpose = StampPurpose::from_u8(reader.read_u8()?)?;
        let epoch_month = reader.read_u16()?;
        let weight_class = reader.read_u16()?;
        if !purpose.is_valid_weight_class(weight_class) {
            return Err(HmnnWireError::InvalidStamp(
                "weight_class invalid for StampPurpose",
            ));
        }
        let cert_bytes = reader.read_fixed::<DELEGATION_CERT_LEN>()?;
        let cert = DelegationCert::from_bytes(&cert_bytes)?;
        let cell_stamp = reader.read_bytes_u16(256)?;
        if cell_stamp.len() != BLIND_SCHNORR_STAMP_LEN {
            return Err(HmnnWireError::InvalidStamp(
                "cell_stamp must be 96 bytes",
            ));
        }
        Ok(Self {
            purpose,
            epoch_month,
            weight_class,
            cert,
            cell_stamp,
        })
    }

    /// Full fail-closed verification of `StampAttachment` against directory metadata,
    /// UTC `+7d`/`+24h` month grace, `min_cert_seq`, tweaked `P_attr`, and `cell_stamp` over `H`.
    pub fn verify(
        &self,
        target_cell_id: &[u8; 32],
        bundle_root: &[u8; 32],
        issuer_entry: &AlliedCellEntry,
        now_utc_secs: u64,
    ) -> Result<(), HmnnWireError> {
        if issuer_entry.status != CellStatus::Active {
            return Err(HmnnWireError::InvalidStamp(
                "issuing cell is not ACTIVE in FederationDirectory",
            ));
        }
        if self.cert.issuer_cell_id != issuer_entry.cell_id {
            return Err(HmnnWireError::InvalidStamp(
                "DelegationCert issuer_cell_id mismatches directory entry",
            ));
        }
        if self.purpose == StampPurpose::Create && self.cert.issuer_cell_id != *target_cell_id {
            return Err(HmnnWireError::InvalidStamp(
                "CREATE stamp must be issued by target home cell",
            ));
        }
        if !self.purpose.is_valid_weight_class(self.weight_class) {
            return Err(HmnnWireError::InvalidStamp(
                "weight_class invalid for purpose",
            ));
        }
        if self.cert.cert_seq < issuer_entry.min_cert_seq {
            return Err(HmnnWireError::InvalidStamp(
                "DelegationCert cert_seq revoked below min_cert_seq",
            ));
        }
        if self.epoch_month < self.cert.valid_from_month
            || self.epoch_month > self.cert.valid_until_month
        {
            return Err(HmnnWireError::InvalidStamp(
                "stamp epoch_month outside DelegationCert validity",
            ));
        }
        if !is_valid_stamp_epoch_month(self.epoch_month, now_utc_secs) {
            return Err(HmnnWireError::InvalidStamp(
                "stamp epoch_month outside UTC +7d/+24h grace window",
            ));
        }
        self.cert.verify_with_root_key(&issuer_entry.root_stamp_pub)?;
        let p_attr = derive_tweaked_pubkey(
            &self.cert.server_base_pub,
            self.purpose,
            self.epoch_month,
            self.weight_class,
        )?;
        let msg_h = compute_stamp_message(
            target_cell_id,
            bundle_root,
            self.purpose,
            self.epoch_month,
            self.weight_class,
        );
        verify_cell_stamp(p_attr, &msg_h, &self.cell_stamp)
    }
}
