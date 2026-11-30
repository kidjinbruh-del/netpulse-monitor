use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const IPC_LIMIT: usize = 1_048_576;
const MAX_PEERS: usize = 8;
const MAX_PENDING: usize = 8;
const MAX_CANDIDATES: usize = 64;
const HELLO: u8 = 1;
const PING: u8 = 2;
const PONG: u8 = 3;
const PEERS: u8 = 4;
const VERSION: u8 = 1;
const DISCOVERY: Duration = Duration::from_secs(60);
const HEARTBEAT: Duration = Duration::from_secs(10);
const PONG_TIMEOUT: Duration = Duration::from_secs(5);
const FRAME_TIMEOUT: Duration = Duration::from_secs(3);
type NodeId = [u8; 32];
type Snapshot = Arc<Mutex<NetworkState>>;

#[derive(Default)]
struct NetworkState {
    peers: Vec<(NodeId, u16)>,
    stopped: bool,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(5 + payload.len());
    bytes.extend_from_slice(&((payload.len() + 1) as u32).to_be_bytes());
    bytes.push(kind);
    bytes.extend_from_slice(payload);
    bytes
}

fn ipc_read(input: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut length = [0; 4];
    if input.read(&mut length[..1])? == 0 {
        return Ok(None);
    }
    input.read_exact(&mut length[1..])?;
    let size = u32::from_be_bytes(length) as usize;
    if !(1..=IPC_LIMIT).contains(&size) {
        return Err(invalid("invalid IPC frame length"));
    }
    let mut message = vec![0; size];
    input.read_exact(&mut message)?;
    Ok(Some(message))
}

#[derive(Clone, Copy)]
struct Identity {
    id: NodeId,
    port: u16,
}

impl Identity {
    fn hello(self) -> Vec<u8> {
        let mut payload = vec![VERSION];
        payload.extend_from_slice(&self.id);
        payload.extend_from_slice(&0_u32.to_be_bytes());
        payload.extend_from_slice(&self.port.to_be_bytes());
        frame(HELLO, &payload)
    }
}

struct Session {
    stream: TcpStream,
    outbound: bool,
    started: Instant,
    peer: Option<Identity>,
    input: Vec<u8>,
    partial_since: Option<Instant>,
    output: Vec<u8>,
    discovery_at: Instant,
    ping_at: Instant,
    missing_pongs: u8,
    sequence: u64,
    awaiting: Option<Instant>,
}

impl Session {
    fn new(stream: TcpStream, outbound: bool, own: Identity, now: Instant) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        stream.set_nodelay(true)?;
        Ok(Self {
            stream,
            outbound,
            started: now,
            peer: None,
            input: Vec::new(),
            partial_since: None,
            output: own.hello(),
            discovery_at: now,
            ping_at: now + HEARTBEAT,
            missing_pongs: 0,
            sequence: 0,
            awaiting: None,
        })
    }

    fn send(&mut self, kind: u8, payload: &[u8]) -> io::Result<()> {
        if self.output.len() > 4096 {
            return Err(invalid("peer output queue full"));
        }
        self.output.extend(frame(kind, payload));
        Ok(())
    }

    fn poll(&mut self, own: Identity, ports: &[u16], now: Instant) -> io::Result<Vec<u16>> {
        if self.peer.is_none() && now.duration_since(self.started) >= FRAME_TIMEOUT {
            return Err(invalid("handshake deadline"));
        }
        if self
            .partial_since
            .is_some_and(|start| now.duration_since(start) >= FRAME_TIMEOUT)
        {
            return Err(invalid("TCP frame deadline"));
        }
        let mut buf = [0; 1024];
        match self.stream.read(&mut buf) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => self.input.extend_from_slice(&buf[..n]),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }

        let mut discovered = Vec::new();
        while self.input.len() >= 4 {
            let length = u32::from_be_bytes(self.input[..4].try_into().unwrap()) as usize;
            if !(1..=1 + 2 * MAX_CANDIDATES).contains(&length) {
                return Err(invalid("invalid TCP frame length"));
            }
            if self.input.len() < 4 + length {
                break;
            }
            let message: Vec<_> = self.input.drain(..4 + length).skip(4).collect();
            self.partial_since = None;
            self.message(own, message[0], &message[1..], &mut discovered)?;
        }
        if !self.input.is_empty() {
            self.partial_since.get_or_insert(now);
        }

        if self.peer.is_some() {
            if self.awaiting.is_some_and(|deadline| now >= deadline) {
                self.awaiting = None;
                self.missing_pongs += 1;
                if self.missing_pongs >= 3 {
                    return Err(invalid("heartbeat deadline"));
                }
            }
            if now >= self.ping_at {
                self.sequence = self.sequence.wrapping_add(1);
                self.send(PING, &self.sequence.to_be_bytes())?;
                self.ping_at = now + HEARTBEAT;
                self.awaiting = Some(now + PONG_TIMEOUT);
            }
            if now >= self.discovery_at {
                let payload: Vec<u8> = ports.iter().flat_map(|port| port.to_be_bytes()).collect();
                self.send(PEERS, &payload)?;
                self.discovery_at = now + DISCOVERY;
            }
        }
        if !self.output.is_empty() {
            match self.stream.write(&self.output) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    self.output.drain(..n);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        }
        Ok(discovered)
    }

    fn message(
        &mut self,
        own: Identity,
        kind: u8,
        data: &[u8],
        ports: &mut Vec<u16>,
    ) -> io::Result<()> {
        match (self.peer, kind, data.len()) {
            (None, HELLO, 39) if data[0] == VERSION => {
                let id = data[1..33].try_into().unwrap();
                let port = u16::from_be_bytes(data[37..39].try_into().unwrap());
                if id == own.id || port == 0 || port == own.port {
                    return Err(invalid("invalid peer identity"));
                }
                self.peer = Some(Identity { id, port });
            }
            (Some(_), PING, 8) => self.send(PONG, data)?,
            (Some(_), PONG, 8) if data == self.sequence.to_be_bytes() => {
                if self.awaiting.take().is_some() {
                    self.missing_pongs = 0;
                }
            }
            (Some(_), PONG, 8) => {}
            (Some(_), PEERS, n) if n % 2 == 0 => {
                ports.extend(
                    data.chunks_exact(2)
                        .map(|pair| u16::from_be_bytes([pair[0], pair[1]])),
                );
            }
            _ => return Err(invalid("unexpected TCP message")),
        }
        Ok(())
    }
}

struct Candidate {
    next_attempt: Instant,
    failures: u32,
}

fn admit(sessions: &mut Vec<Session>, session: Session, own: Identity) {
    if let Some(peer) = session.peer {
        if let Some(index) = sessions
            .iter()
            .position(|s| s.peer.is_some_and(|p| p.id == peer.id))
        {
            let prefer_outbound = own.id < peer.id;
            if session.outbound == prefer_outbound && sessions[index].outbound != prefer_outbound {
                sessions[index] = session;
            }
            return;
        }
        if sessions.iter().filter(|s| s.peer.is_some()).count() >= MAX_PEERS {
            return;
        }
    }
    sessions.push(session);
}

fn run_network(
    listener: TcpListener,
    own: Identity,
    seeds: Vec<u16>,
    snapshot: Snapshot,
    stopped: Arc<AtomicBool>,
) {
    let mut candidates = BTreeMap::new();
    let mut sessions: Vec<Session> = Vec::new();
    let mut discovered = seeds;
    while !stopped.load(Ordering::Relaxed) {
        let now = Instant::now();
        let ports: Vec<u16> = candidates.keys().copied().collect();
        for mut session in std::mem::take(&mut sessions) {
            match session.poll(own, &ports, now) {
                Ok(mut ports) => {
                    if let Some(peer) = session.peer {
                        discovered.push(peer.port);
                    }
                    discovered.append(&mut ports);
                    admit(&mut sessions, session, own);
                }
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {}
                Err(error) => eprintln!(
                    "peer {}: {error}",
                    session
                        .stream
                        .peer_addr()
                        .map_or_else(|_| "?".into(), |address| address.to_string())
                ),
            }
        }
        for port in discovered.drain(..) {
            if port != 0 && port != own.port && candidates.len() < MAX_CANDIDATES {
                candidates.entry(port).or_insert(Candidate {
                    next_attempt: now,
                    failures: 0,
                });
            }
        }
        let peers: Vec<_> = sessions.iter().filter_map(|s| s.peer).collect();
        {
            let mut current = snapshot.lock().unwrap();
            current.peers.clear();
            current
                .peers
                .extend(peers.iter().map(|peer| (peer.id, peer.port)));
        }
        if sessions.len() - peers.len() < MAX_PENDING {
            match listener.accept() {
                Ok((stream, _)) => {
                    if let Ok(session) = Session::new(stream, false, own, now) {
                        sessions.push(session);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    eprintln!("listener: {error}");
                    break;
                }
            }
        }
        // Keep room for inbound handshakes while an outbound attempt is pending.
        if peers.len() < MAX_PEERS
            && sessions.len() - peers.len() < MAX_PENDING
            && !sessions.iter().any(|s| s.outbound && s.peer.is_none())
        {
            for peer in &peers {
                if let Some(candidate) = candidates.get_mut(&peer.port) {
                    candidate.failures = 0;
                    candidate.next_attempt = now + Duration::from_secs(1);
                }
            }
            if let Some((&port, candidate)) = candidates
                .iter_mut()
                .filter(|(port, entry)| {
                    entry.next_attempt <= now && !peers.iter().any(|p| p.port == **port)
                })
                .min_by_key(|(_, entry)| entry.next_attempt)
            {
                candidate.failures = (candidate.failures + 1).min(6);
                candidate.next_attempt = now + Duration::from_secs(1 << (candidate.failures - 1));
                let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
                if let Ok(stream) = TcpStream::connect_timeout(&address, Duration::from_millis(150))
                {
                    if let Ok(session) = Session::new(stream, true, own, Instant::now()) {
                        sessions.push(session);
                    }
                }
            }
        }
        thread::sleep(Duration::from_millis(15));
    }
    let mut current = snapshot.lock().unwrap();
    current.peers.clear();
    current.stopped = true;
}

fn serve_ipc(own: Identity, snapshot: &Snapshot) -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    output.write_all(&frame(
        1,
        &[
            VERSION,
            own.port.to_be_bytes()[0],
            own.port.to_be_bytes()[1],
        ],
    ))?;
    output.flush()?;
    while let Some(message) = ipc_read(&mut input)? {
        let response = match message[0] {
            2 => frame(3, &message[1..]),
            4 if message.len() == 1 => {
                let status = snapshot.lock().unwrap();
                if status.stopped {
                    return Err(invalid("TCP listener stopped"));
                }
                let mut payload = Vec::with_capacity(status.peers.len() * 34);
                for (id, port) in &status.peers {
                    payload.extend(id);
                    payload.extend(port.to_be_bytes());
                }
                frame(4, &payload)
            }
            5 if message.len() == 1 => break,
            _ => frame(255, b"unsupported IPC command"),
        };
        output.write_all(&response)?;
        output.flush()?;
    }
    Ok(())
}

fn parse_id(value: &str) -> io::Result<NodeId> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid("expected 64 hexadecimal digits for node ID"));
    }
    let mut id = [0; 32];
    for (index, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[2 * index..][..2], 16).unwrap();
    }
    Ok(id)
}

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let id = parse_id(&args.next().ok_or_else(|| invalid("missing node ID"))?)?;
    let port = args
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| invalid("expected TCP port"))?;
    let seeds = args
        .map(|value| {
            value
                .parse::<u16>()
                .map_err(|_| invalid("invalid seed port"))
        })
        .collect::<io::Result<Vec<_>>>()?;
    if seeds.len() > MAX_CANDIDATES || seeds.contains(&0) {
        return Err(invalid("invalid seed list"));
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    listener.set_nonblocking(true)?;
    let own = Identity {
        id,
        port: listener.local_addr()?.port(),
    };
    let snapshot = Snapshot::default();
    let stopped = Arc::new(AtomicBool::new(false));
    let network_snapshot = Arc::clone(&snapshot);
    let network_stop = Arc::clone(&stopped);
    let network =
        thread::spawn(move || run_network(listener, own, seeds, network_snapshot, network_stop));
    let result = serve_ipc(own, &snapshot);
    stopped.store(true, Ordering::Relaxed);
    network
        .join()
        .map_err(|_| io::Error::other("network worker panicked"))?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_drops_peer_after_three_expired_pings() -> io::Result<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let client = TcpStream::connect(listener.local_addr()?)?;
        let (stream, _) = listener.accept()?;
        let start = Instant::now();
        let own = Identity {
            id: [1; 32],
            port: 9101,
        };
        let mut session = Session::new(stream, false, own, start)?;
        session.peer = Some(Identity {
            id: [2; 32],
            port: 9102,
        });
        for round in 1..=3 {
            let ping_at = start + HEARTBEAT * round;
            session.poll(own, &[], ping_at)?;
            let result = session.poll(own, &[], ping_at + PONG_TIMEOUT);
            if round < 3 {
                result?;
            } else {
                assert_eq!(result.unwrap_err().to_string(), "heartbeat deadline");
            }
        }
        drop(client);
        Ok(())
    }
}
