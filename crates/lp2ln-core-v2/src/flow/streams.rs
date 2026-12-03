//! Ordered duplex records on independently flow-controlled direct QUIC streams.
use super::*;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

const STREAM_MODE: &[u8] = b"lp2ln/direct-streams/1";
const STREAM_KIND: u8 = 7;
pub const STREAM_PAYLOAD: usize = MAX_RECORD_SIZE - OVERHEAD;
const STREAM_LIMIT: usize = 8;

pub struct DirectStreamSession {
    flow: Flow,
    slots: Arc<Semaphore>,
}

impl Flow {
    /// Both applications must select this mode. Consuming the Flow gives one
    /// owner the right to accept additional streams on this connection.
    pub async fn into_stream_session(self) -> Result<DirectStreamSession> {
        ensure!(self.sender.0.circuit_hop.is_none(), FlowError::Unsupported);
        ensure!(
            self.control().exchange(STREAM_MODE).await? == STREAM_MODE,
            FlowError::Unsupported
        );
        Ok(DirectStreamSession {
            flow: self,
            slots: Arc::new(Semaphore::new(STREAM_LIMIT)),
        })
    }
}

impl DirectStreamSession {
    pub fn flow(&self) -> &Flow {
        &self.flow
    }

    pub async fn recv(&mut self) -> Result<Bytes, FlowError> {
        self.flow.recv().await
    }

    pub async fn open_stream(&self) -> Result<FlowStream> {
        self.establish_stream(true).await
    }
    pub async fn accept_stream(&self) -> Result<FlowStream> {
        self.establish_stream(false).await
    }

    async fn establish_stream(&self, opening: bool) -> Result<FlowStream> {
        let flow = &self.flow;
        let shared = &flow.sender.0;
        shared.close_on_path_change()?;
        let slot = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| FlowError::QueueFull)?;
        // Key scratch, one frame and one decoded record in each direction.
        let credit = shared
            .budget
            .native(6 * MAX_RECORD_SIZE)
            .ok_or(FlowError::QueueFull)?;
        // An idle accept belongs to the caller. Bound negotiation once a stream exists.
        let (send, recv) = if opening {
            tokio::time::timeout(HANDSHAKE_TIMEOUT, shared.connection.open_bi()).await??
        } else {
            shared.connection.accept_bi().await?
        };
        let mut digest = Sha256::new();
        digest.update(STREAM_MODE);
        digest.update(flow.id.0);
        digest.update(u64::from(send.id()).to_be_bytes());
        let id = FlowId(digest.finalize()[..16].try_into()?);
        let peer = shared.link.peer.as_str();
        let mut control = ControlStream { send, recv };
        let keys = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let binding = security::authenticate_link(
                &shared.connection,
                &mut control,
                &flow.identity,
                opening.then_some((peer, id, flow.protocol)),
                |p, proto| p == peer && proto == flow.protocol,
            )
            .await?;
            ensure!(binding.id == id, "stream does not belong to this Flow");
            let mut keys = security::noise_xx(&mut control, &binding, &flow.identity, 0).await?;
            confirm(&mut control, &mut keys, &shared.clock, binding.role).await?;
            Ok::<_, anyhow::Error>(keys)
        })
        .await??;
        let state = Arc::new(StreamState {
            keys: Mutex::new(keys),
            shared: shared.clone(),
            _slot: slot,
            _credit: credit,
        });
        Ok(FlowStream(
            FlowStreamWriter {
                state: state.clone(),
                send: Some(control.send),
            },
            FlowStreamReader {
                state,
                recv: Some(control.recv),
                finished: false,
            },
        ))
    }
}

struct StreamState {
    keys: Mutex<RecordKeys>,
    shared: Arc<FlowShared>,
    _slot: OwnedSemaphorePermit,
    _credit: IngressPermit,
}

pub struct FlowStream(FlowStreamWriter, FlowStreamReader);
impl FlowStream {
    pub fn split(self) -> (FlowStreamWriter, FlowStreamReader) {
        (self.0, self.1)
    }
}

pub struct FlowStreamWriter {
    state: Arc<StreamState>,
    send: Option<quinn::SendStream>,
}

impl FlowStreamWriter {
    /// One ordered message. Cancellation after a partial write ends this half-stream.
    pub async fn send(&mut self, data: &[u8]) -> Result<()> {
        ensure!(
            !data.is_empty() && data.len() <= STREAM_PAYLOAD,
            FlowError::TooLarge
        );
        self.write_record(data).await
    }

    async fn write_record(&mut self, data: &[u8]) -> Result<()> {
        self.state.shared.close_on_path_change()?;
        let mut send = self.send.take().ok_or(FlowError::Closed)?;
        let wire = self.state.keys.lock().unwrap().seal(STREAM_KIND, 0, data)?;
        send.write_all(&(wire.len() as u16).to_be_bytes()).await?;
        send.write_all(&wire).await?;
        self.send = Some(send);
        Ok(())
    }

    /// Sends an authenticated end record. A bare transport FIN is truncation.
    pub async fn finish(mut self) -> Result<()> {
        self.write_record(&[]).await?;
        self.send.take().ok_or(FlowError::Closed)?.finish()?;
        Ok(())
    }
}

pub struct FlowStreamReader {
    state: Arc<StreamState>,
    recv: Option<quinn::RecvStream>,
    finished: bool,
}

impl FlowStreamReader {
    /// None is returned only after authenticated EOF. Cancelling an in-progress
    /// read abandons this half-stream rather than parsing a partial frame again.
    pub async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        if self.finished {
            return Ok(None);
        }
        self.state.shared.close_on_path_change()?;
        let mut recv = self.recv.take().ok_or(FlowError::Closed)?;
        let mut prefix = [0; 2];
        recv.read_exact(&mut prefix).await?;
        let len = u16::from_be_bytes(prefix) as usize;
        ensure!(
            (OVERHEAD..=MAX_RECORD_SIZE).contains(&len),
            "invalid stream record size"
        );
        let mut wire = vec![0; len];
        recv.read_exact(&mut wire).await?;
        let (expiry, data) = self
            .state
            .keys
            .lock()
            .unwrap()
            .open(STREAM_KIND, &wire)
            .map_err(|_| anyhow::anyhow!("invalid authenticated stream record"))?;
        ensure!(expiry == 0, "unexpected reliable record expiry");
        self.state.shared.close_on_path_change()?;
        if data.is_empty() {
            self.finished = true;
            Ok(None)
        } else {
            self.recv = Some(recv);
            Ok(Some(data))
        }
    }
}
