//! `gateway::tests::support::commit_ack_proxy` — Isolated PostgreSQL wire fault proxy for gateway read-lease commit acknowledgements.
//! Depends-on: crates=[tokio]; services=[HTTP(gateway), PostgreSQL(role_gateway)]; env=[HUMAUX_GATEWAY_PG_DSN]; modules=[]
//! Called-by: [gateway::tests::mcp_gateway, gateway::tests::recall_provenance]
//! Invariants: [the proxy drops one matching COMMIT response and observes a durable slot readback]
//! Spec: Baseline §79; #345

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
};

#[derive(Clone, Copy, Debug)]
pub(super) enum CommitAckFault {
    WriteReceipt,
    ReadHold,
    ReadHoldAndReadback,
    ReadSettlement,
    ReadSettlementAndReadback,
    RejectedReadSettlement,
    LateRelease { lose_ack: bool },
}

impl CommitAckFault {
    fn statement(self) -> &'static [u8] {
        match self {
            // dep-map: allow table-write — forwarded fixture bytes are inspected, not executed
            // dep-map: allow table-undeclared — forwarded fixture bytes are inspected, not executed
            Self::WriteReceipt => b"INSERT INTO control.operation_receipts",
            // dep-map: allow table-undeclared — read-only matching of forwarded fixture bytes; the proxy issues no SQL
            Self::ReadHold | Self::ReadHoldAndReadback => b"FROM control.hold_memory_read_slot(",
            Self::ReadSettlement
            | Self::ReadSettlementAndReadback
            | Self::RejectedReadSettlement
            | Self::LateRelease { .. } => {
                // dep-map: allow table-undeclared — read-only matching of forwarded fixture bytes; the proxy issues no SQL
                b"FROM control.finish_memory_read_slot("
            }
        }
    }

    fn drops_readback(self) -> bool {
        matches!(
            self,
            Self::ReadHoldAndReadback | Self::ReadSettlementAndReadback
        )
    }

    fn drops(self, tag: u8, payload: &[u8]) -> bool {
        match self {
            Self::RejectedReadSettlement => {
                tag == b'E'
                    && payload
                        .windows(READ_SETTLEMENT_REJECTION.len())
                        .any(|bytes| bytes == READ_SETTLEMENT_REJECTION)
            }
            Self::LateRelease { lose_ack: false } => false,
            _ => tag == b'C' && payload == b"COMMIT\0",
        }
    }
}

pub(super) const READ_SETTLEMENT_REJECTION: &[u8] =
    b"memory.get acceptance rejects settlement commit";

struct CommitAckWitness {
    statement_sent: AtomicBool,
    reply_dropped: AtomicBool,
    readback_sent: AtomicBool,
    readback_reply_dropped: AtomicBool,
    release_commit_seen: std::sync::OnceLock<Instant>,
    release_readback_delayed: AtomicBool,
    release_fault_armed: AtomicBool,
}

pub(super) struct CommitAckProxy {
    address: SocketAddr,
    witness: Arc<CommitAckWitness>,
    stopped: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl CommitAckProxy {
    pub(super) fn port(&self) -> u16 {
        self.address.port()
    }

    pub(super) fn release_snapshot_and_disarm(&self) -> (Duration, bool, bool) {
        let since_commit = self
            .witness
            .release_commit_seen
            .get()
            .expect("PostgreSQL acknowledged the release")
            .elapsed();
        let delayed = self
            .witness
            .release_readback_delayed
            .load(Ordering::Acquire);
        let dropped = self.witness.reply_dropped.load(Ordering::Acquire);
        self.witness
            .release_fault_armed
            .store(false, Ordering::Release);
        (since_commit, delayed, dropped)
    }

    pub(super) async fn shutdown(self) -> Result<(bool, bool, bool, bool), String> {
        let Self {
            witness,
            stopped,
            task,
            ..
        } = self;
        stopped.store(true, Ordering::Release);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .map_err(|_| "COMMIT-ACK proxy did not stop within 5s".to_owned())
            .and_then(|result| result.map_err(|_| "COMMIT-ACK proxy task panicked".to_owned()))?;
        Ok((
            witness.statement_sent.load(Ordering::Acquire),
            witness.reply_dropped.load(Ordering::Acquire),
            witness.readback_sent.load(Ordering::Acquire),
            witness.readback_reply_dropped.load(Ordering::Acquire),
        ))
    }
}

pub(super) async fn start_commit_ack_proxy(
    fault: CommitAckFault,
) -> Result<CommitAckProxy, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| "bind COMMIT-ACK proxy".to_owned())?;
    let address = listener
        .local_addr()
        .map_err(|_| "read COMMIT-ACK proxy address".to_owned())?;
    let witness = Arc::new(CommitAckWitness {
        statement_sent: AtomicBool::new(false),
        reply_dropped: AtomicBool::new(false),
        readback_sent: AtomicBool::new(false),
        readback_reply_dropped: AtomicBool::new(false),
        release_commit_seen: std::sync::OnceLock::new(),
        release_readback_delayed: AtomicBool::new(false),
        release_fault_armed: AtomicBool::new(true),
    });
    let stopped = Arc::new(AtomicBool::new(false));
    let task_witness = Arc::clone(&witness);
    let task_stopped = Arc::clone(&stopped);
    let task = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        while !task_stopped.load(Ordering::Acquire) {
            while connections.try_join_next().is_some() {}
            if let Ok(Ok((client, _))) =
                tokio::time::timeout(Duration::from_millis(50), listener.accept()).await
            {
                let witness = Arc::clone(&task_witness);
                connections.spawn(async move {
                    let _ = proxy_postgres_connection(client, witness, fault).await;
                });
            }
        }
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    });
    Ok(CommitAckProxy {
        address,
        witness,
        stopped,
        task,
    })
}

async fn proxy_postgres_connection(
    client: TcpStream,
    witness: Arc<CommitAckWitness>,
    fault: CommitAckFault,
) -> Result<(), String> {
    // Upstream = the gateway role DSN's authority (host:port), never a machine-local literal —
    // the fixture already validated host == 127.0.0.1 and the port matches HUMAUX_TEST_PG_DSN.
    let upstream_authority = std::env::var("HUMAUX_GATEWAY_PG_DSN")
        .ok()
        .and_then(|dsn| dsn.rsplit_once('@').map(|(_, rest)| rest.to_owned()))
        .and_then(|rest| {
            rest.split_once('/')
                .map(|(authority, _)| authority.to_owned())
        })
        .expect("HUMAUX_GATEWAY_PG_DSN must be postgres://<user>:<pw>@<host>:<port>/<db>");
    // dep: HTTP(gateway) — test helper dials the gateway's own HTTP listener as an upstream proxy hop
    let upstream = TcpStream::connect(upstream_authority.as_str())
        .await
        .map_err(|_| "connect isolated PostgreSQL from proxy".to_owned())?;
    let statement_sent = Arc::new(AtomicBool::new(false));
    let readback_sent = Arc::new(AtomicBool::new(false));
    let (client_read, client_write) = client.into_split();
    let (postgres_read, postgres_write) = upstream.into_split();
    tokio::select! {
        result = forward_client_to_postgres(client_read, postgres_write, Arc::clone(&statement_sent), Arc::clone(&readback_sent), Arc::clone(&witness), fault) => result,
        result = forward_postgres_to_client(postgres_read, client_write, statement_sent, readback_sent, witness, fault) => result,
    }
}

async fn forward_client_to_postgres(
    mut client: tokio::net::tcp::OwnedReadHalf,
    mut postgres: tokio::net::tcp::OwnedWriteHalf,
    statement_sent: Arc<AtomicBool>,
    readback_sent: Arc<AtomicBool>,
    witness: Arc<CommitAckWitness>,
    fault: CommitAckFault,
) -> Result<(), String> {
    // dep-map: allow table-undeclared — read-only matching of forwarded fixture bytes; the proxy issues no SQL
    const READBACK: &[u8] = b"FROM control.lookup_memory_read_slot(";
    let statement = fault.statement();
    let keep = statement.len().max(READBACK.len()) - 1;
    let mut buffer = [0_u8; 8_192];
    let mut tail = Vec::new();
    loop {
        let read = client
            .read(&mut buffer)
            .await
            .map_err(|_| "read PostgreSQL client bytes".to_owned())?;
        if read == 0 {
            return Ok(());
        }
        tail.extend_from_slice(&buffer[..read]);
        if !statement_sent.load(Ordering::Acquire)
            && tail
                .windows(statement.len())
                .any(|bytes| bytes == statement)
        {
            statement_sent.store(true, Ordering::Release);
            witness.statement_sent.store(true, Ordering::Release);
        }
        if (witness.reply_dropped.load(Ordering::Acquire)
            || witness.release_commit_seen.get().is_some())
            && tail.windows(READBACK.len()).any(|bytes| bytes == READBACK)
        {
            readback_sent.store(true, Ordering::Release);
            witness.readback_sent.store(true, Ordering::Release);
        }
        postgres
            .write_all(&buffer[..read])
            .await
            .map_err(|_| "forward PostgreSQL client bytes".to_owned())?;
        if tail.len() > keep {
            tail.drain(..tail.len() - keep);
        }
    }
}

async fn forward_postgres_to_client(
    mut postgres: tokio::net::tcp::OwnedReadHalf,
    mut client: tokio::net::tcp::OwnedWriteHalf,
    statement_sent: Arc<AtomicBool>,
    readback_sent: Arc<AtomicBool>,
    witness: Arc<CommitAckWitness>,
    fault: CommitAckFault,
) -> Result<(), String> {
    loop {
        let mut tag = [0_u8; 1];
        match postgres.read_exact(&mut tag).await {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(_) => return Err("read PostgreSQL backend tag".into()),
        }
        let mut length = [0_u8; 4];
        postgres
            .read_exact(&mut length)
            .await
            .map_err(|_| "read PostgreSQL backend length".to_owned())?;
        let length = u32::from_be_bytes(length);
        if !(4..=1_048_576).contains(&length) {
            return Err("invalid PostgreSQL backend frame length".into());
        }
        let mut payload = vec![0_u8; (length - 4) as usize];
        postgres
            .read_exact(&mut payload)
            .await
            .map_err(|_| "read PostgreSQL backend payload".to_owned())?;
        if matches!(fault, CommitAckFault::LateRelease { .. })
            && tag[0] == b'C'
            && payload == b"COMMIT\0"
            && statement_sent.load(Ordering::Acquire)
            && witness.release_commit_seen.set(Instant::now()).is_ok()
        {
            tokio::time::sleep(Duration::from_secs(4)).await;
        }
        if matches!(fault, CommitAckFault::LateRelease { .. })
            && witness.release_fault_armed.load(Ordering::Acquire)
            && tag[0] == b'D'
            && readback_sent.load(Ordering::Acquire)
            && !witness
                .release_readback_delayed
                .swap(true, Ordering::AcqRel)
        {
            tokio::time::sleep(Duration::from_secs(12)).await;
        }
        if fault.drops(tag[0], &payload)
            && statement_sent.load(Ordering::Acquire)
            && !witness.reply_dropped.swap(true, Ordering::AcqRel)
        {
            return Ok(());
        }
        if fault.drops_readback()
            && tag[0] == b'D'
            && readback_sent.load(Ordering::Acquire)
            && !witness.readback_reply_dropped.swap(true, Ordering::AcqRel)
        {
            return Ok(());
        }
        client
            .write_all(&tag)
            .await
            .map_err(|_| "forward PostgreSQL backend tag".to_owned())?;
        client
            .write_all(&length.to_be_bytes())
            .await
            .map_err(|_| "forward PostgreSQL backend length".to_owned())?;
        client
            .write_all(&payload)
            .await
            .map_err(|_| "forward PostgreSQL backend payload".to_owned())?;
    }
}
