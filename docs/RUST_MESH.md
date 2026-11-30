# Rust TCP mesh

NetPulse supports an opt-in loopback TCP mesh for running several local
instances. It uses a standalone Rust binary and the Python standard library.
The Rust crate is licensed under [AGPL-3.0](../rust_engine/LICENSE).
The WebSocket bridge still provides P2P_Core RPC, remote metrics and services.

## Run a local mesh

1. Build with `cargo build --release --locked --manifest-path rust_engine/Cargo.toml`.
2. Give each NetPulse instance a separate configuration and web port.
3. Set `p2p.rust` in the configuration:

   ```json
   {
     "enabled": true,
     "node_id": "lab-b",
     "port": 9102,
     "seed_ports": [9101]
   }
   ```

   Use a unique `node_id` per instance. The first node can start with an empty
   seed list. Use `port: 0` for an OS-assigned port or set `binary` to a custom
   path. `p2p.enabled` continues to control the existing WebSocket bridge.
4. Open **Узлы P2P** or inspect `GET /api/p2pstatus`. The `rust` field shows
   readiness, local port and the active peer list. Restart the NetPulse instance
   after changing its Rust engine configuration or after engine failure.

## Protocol

IPC and TCP each use a four-byte unsigned big-endian length followed by a
one-byte message type and the payload. Length includes the type.
IPC accepts up to 1 MiB per frame and supports ready, ping/pong, status and
shutdown. Rust writes diagnostics to stderr and Python sends them to the
existing log.

TCP peers exchange protocol version, node ID, capabilities and listening port.
A node maintains at most eight active peers and eight pending handshakes.
Connections stay on `127.0.0.1`. Node IDs identify sessions but provide no
authentication. Discovery shares bounded lists of loopback ports. Heartbeat
tracks missed replies and removes dead peers. This protocol has no wire
compatibility with P2P_Core WebSocket nodes.
