from __future__ import annotations

import hashlib
import logging
import os
from pathlib import Path
import queue
import struct
import subprocess
import threading

logger = logging.getLogger(__name__)
FRAME_LIMIT = 1_048_576
MAX_PEERS = 8
HEADER = struct.Struct("!I")
PEER = struct.Struct("!32sH")


class EngineError(RuntimeError):
    pass


def read_frame(stream):
    header = stream.read(HEADER.size)
    if len(header) != HEADER.size:
        raise EngineError("IPC closed before frame header")
    size, = HEADER.unpack(header)
    if not 1 <= size <= FRAME_LIMIT:
        raise EngineError("Invalid IPC length")
    body = stream.read(size)
    if len(body) != size:
        raise EngineError("IPC closed during frame")
    return body[0], body[1:]


class RustMesh:
    """Optional localhost mesh supervised by the web server."""

    def __init__(self, config):
        self._config = config
        self._process = None
        self._lock = threading.RLock()
        self._port = None
        self._error = None
        self._responses = None
        self._readers = []

    def _command(self):
        default = Path(__file__).resolve().parents[1] / "rust_engine" / "target" / "release"
        name = "netpulse-mesh.exe" if os.name == "nt" else "netpulse-mesh"
        binary = Path(self._config.get("binary") or default / name).resolve()
        node_id = str(self._config.get("node_id", "")).strip()
        port = self._config.get("port", 0)
        seeds = self._config.get("seed_ports", [])
        if not node_id:
            raise EngineError("Set p2p.rust.node_id to a unique name")
        if type(port) is not int or not 0 <= port <= 65535:
            raise EngineError("Invalid Rust mesh port")
        if not isinstance(seeds, list) or len(seeds) > 64 or any(
            type(seed) is not int or not 1 <= seed <= 65535 for seed in seeds
        ):
            raise EngineError("Invalid Rust mesh seed ports")
        identity = hashlib.sha256(node_id.encode("utf-8")).hexdigest()
        return [str(binary), identity, str(port), *map(str, seeds)]

    def start(self):
        with self._lock:
            if self._process is not None:
                return
            try:
                process = subprocess.Popen(
                    self._command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                self._process = process
                responses = queue.Queue(maxsize=4)
                self._responses = responses
                readers = [
                    threading.Thread(target=self._read_answers, args=(process.stdout, responses), daemon=True),
                    threading.Thread(target=self._read_logs, args=(process.stderr,), daemon=True),
                ]
                for reader in readers:
                    reader.start()
                    self._readers.append(reader)
                kind, payload = self._receive()
                if kind != 1 or len(payload) != 3 or payload[0] != 1:
                    raise EngineError("Invalid IPC startup message")
                self._port = int.from_bytes(payload[1:], "big")
                self._error = None
            except (EngineError, OSError) as error:
                self._fail(error)

    @staticmethod
    def _read_answers(stream, responses):
        try:
            while True:
                responses.put_nowait(read_frame(stream))
        except (EngineError, OSError) as error:
            try:
                responses.put_nowait(error)
            except queue.Full:
                pass
        except queue.Full:
            logger.warning("Rust mesh sent unsolicited IPC messages")

    @staticmethod
    def _read_logs(stream):
        for line in stream:
            logger.warning("Rust mesh: %s", line.decode("utf-8", errors="replace").rstrip())

    def _receive(self):
        try:
            result = self._responses.get(timeout=1.5)
        except queue.Empty as error:
            raise EngineError("Rust mesh IPC timed out") from error
        if isinstance(result, Exception):
            raise EngineError(str(result))
        return result

    def _send(self, kind, payload=b""):
        stream = self._process.stdin
        stream.write(HEADER.pack(len(payload) + 1) + bytes([kind]) + payload)
        stream.flush()

    def status(self):
        with self._lock:
            if self._process is not None:
                try:
                    self._send(4)
                    kind, data = self._receive()
                    if kind != 4 or len(data) % PEER.size or len(data) > MAX_PEERS * PEER.size:
                        raise EngineError("Invalid IPC status")
                    return {
                        "ready": True, "port": self._port, "limit": MAX_PEERS,
                        "peers": [{"id": node.hex(), "port": port}
                                  for node, port in PEER.iter_unpack(data)],
                    }
                except (EngineError, OSError) as error:
                    self._fail(error)
            return {"ready": False, "error": self._error or "Rust mesh stopped"}

    def _fail(self, error):
        self._error = str(error)
        logger.warning("Rust mesh unavailable: %s", error)
        self._close()

    def _close(self):
        process, self._process = self._process, None
        if process is None:
            return
        if process.poll() is None:
            process.kill()
        process.wait()
        for reader in self._readers:
            reader.join()
        self._readers.clear()
        for pipe in (process.stdin, process.stdout, process.stderr):
            try:
                pipe.close()
            except OSError:
                # Windows can report a terminated child pipe as EINVAL.
                pass
        self._port = None
        self._responses = None

    def stop(self):
        with self._lock:
            if self._process is None:
                return
            try:
                self._send(5)
                code = self._process.wait(timeout=1.5)
                if code:
                    logger.warning("Rust mesh exited with code %s", code)
            except (OSError, subprocess.TimeoutExpired) as error:
                logger.warning("Rust mesh shutdown: %s", error)
            finally:
                self._close()
