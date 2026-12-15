//! Minimal `humoco-node` CLI binary (`keygen`, `genesis`, `serve`, `status`).

use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use humoco_node::{
    build_notary_router, HttpAppState, HttpPeerTransport, NodeConfig, NodeEngine, NodeStorage,
    RelayCoordinator, SystemClock,
};
use humoco_proto::hmnn::{CellGenesis, CellMode, OperatorEntry, QuorumSigBundle, RosterCheckpoint};
use rand::RngCore;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "humoco-node",
    version,
    about = "HuMoCo HMNN v2+ Blind Notary Node"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generates a cold `gov` and hot `lock` Ed25519 keypair.
    Keygen,
    /// Creates a self-signed 1-operator bootstrap CellGenesis JSON file for local testing.
    Genesis {
        #[arg(long)]
        cell_name: String,
        #[arg(long)]
        base_url: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Runs the HTTP/2 notary node on `--listen` using `--db` and `--genesis`.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8443")]
        listen: String,
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        genesis: PathBuf,
        #[arg(long)]
        lock_sk_hex: String,
    },
    /// Queries `GET /v1/status` from a running node.
    Status {
        #[arg(long)]
        url: String,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    let cli = Cli::parse();
    match cli.cmd {
        Command::Keygen => {
            let mut rng = rand::thread_rng();
            let mut gov = [0u8; 32];
            let mut lock = [0u8; 32];
            rng.fill_bytes(&mut gov);
            rng.fill_bytes(&mut lock);
            let gov_sk = SigningKey::from_bytes(&gov);
            let lock_sk = SigningKey::from_bytes(&lock);
            println!("gov_sk_hex={}", hex::encode(gov_sk.to_bytes()));
            println!(
                "gov_pub_hex={}",
                hex::encode(gov_sk.verifying_key().to_bytes())
            );
            println!("lock_sk_hex={}", hex::encode(lock_sk.to_bytes()));
            println!(
                "lock_pub_hex={}",
                hex::encode(lock_sk.verifying_key().to_bytes())
            );
        }
        Command::Genesis {
            cell_name,
            base_url,
            out,
        } => {
            let mut rng = rand::thread_rng();
            let mut gov = [0u8; 32];
            let mut lock = [0u8; 32];
            let mut root = [0u8; 32];
            let mut nonce = [0u8; 32];
            rng.fill_bytes(&mut gov);
            rng.fill_bytes(&mut lock);
            rng.fill_bytes(&mut root);
            rng.fill_bytes(&mut nonce);
            let gov_sk = SigningKey::from_bytes(&gov);
            let lock_sk = SigningKey::from_bytes(&lock);
            let root_sk = SigningKey::from_bytes(&root);
            let now = humoco_node::Clock::now_utc_secs(&SystemClock);
            let op = OperatorEntry {
                gov_pub: gov_sk.verifying_key().to_bytes(),
                lock_pub: lock_sk.verifying_key().to_bytes(),
                base_url,
            };
            let roster = RosterCheckpoint {
                network_id: [0u8; 32],
                epoch_id: 0,
                prev_roster_hash: [0u8; 32],
                protocol_version: 1,
                key_suite: 1,
                cell_mode: CellMode::Active,
                drain_until_quarter: 0,
                issued_at: now,
                roster_valid_until: now + humoco_proto::hmnn::ROSTER_MAX_VALIDITY_SECS,
                notice_published_at: 0,
                root_stamp_pub: root_sk.verifying_key().to_bytes(),
                min_cert_seq: 1,
                max_retention_quarters: 44,
                snapshot_root: [0u8; 32],
                operators: vec![op],
                gov_quorum_sigs: QuorumSigBundle {
                    signer_bitmap: 0,
                    sigs: Vec::new(),
                },
            };
            let genesis = CellGenesis::create_signed(now, nonce, cell_name, roster, &[&gov_sk])?;
            std::fs::write(&out, serde_json::to_vec_pretty(&genesis)?)?;
            println!(
                "wrote CellGenesis network_id={} to {}",
                hex::encode(genesis.verify()?),
                out.display()
            );
        }
        Command::Serve {
            listen,
            db,
            genesis,
            lock_sk_hex,
        } => {
            let gen_bytes = std::fs::read(&genesis)?;
            let cell_gen: CellGenesis = serde_json::from_slice(&gen_bytes)?;
            let _ = cell_gen.verify()?;
            let sk_bytes = humoco_proto::decode_hex_fixed::<32>(&lock_sk_hex)?;
            let lock_sk = SigningKey::from_bytes(&sk_bytes);
            let clock = Arc::new(SystemClock);
            let storage = Arc::new(NodeStorage::open(&db, Some(&cell_gen.initial_roster))?);
            let engine = Arc::new(NodeEngine::new(
                storage,
                clock.clone(),
                lock_sk.clone(),
                NodeConfig::default(),
            ));
            let transport = Arc::new(HttpPeerTransport::new(lock_sk, clock)?);
            let coordinator = Arc::new(RelayCoordinator::new(engine, transport));
            let router = build_notary_router(HttpAppState::new(coordinator));
            let listener = tokio::net::TcpListener::bind(&listen).await?;
            tracing::info!("humoco-node listening on {listen}");
            axum::serve(listener, router).await?;
        }
        Command::Status { url } => {
            let body = reqwest::get(format!("{url}/v1/status"))
                .await?
                .text()
                .await?;
            println!("{body}");
        }
    }
    Ok(())
}
