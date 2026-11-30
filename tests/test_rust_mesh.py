import os
from pathlib import Path
import socket
import subprocess
import time
from urllib.request import urlopen
from threading import Thread
import json

import pytest

from netpulse.rust_mesh import HEADER, RustMesh, read_frame
from netpulse.server import BackupManager, build_server
from tests.test_netpulse import MiniService


@pytest.fixture
def binary():
    configured = os.environ.get("NP_RUST_MESH_BINARY")
    if not configured:
        pytest.skip("Set NP_RUST_MESH_BINARY to a built netpulse-mesh executable")
    path = Path(configured).resolve()
    assert path.is_file(), path
    return str(path)


def eventually(condition, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = condition()
        if result:
            return result
        time.sleep(.05)
    pytest.fail("Condition did not become true")


def test_ipc_round_trip_length_and_exit(binary):
    def launch():
        return subprocess.Popen(
            [binary, "01" * 32, "0"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    with launch() as process:
        assert read_frame(process.stdout)[0] == 1
        for index in range(1000):
            payload = index.to_bytes(4, "big")
            process.stdin.write(HEADER.pack(5) + b"\x02" + payload)
            process.stdin.flush()
            assert read_frame(process.stdout) == (3, payload)
        process.stdin.write(HEADER.pack(1) + b"\x05")
        process.stdin.flush()
        assert process.wait(timeout=2) == 0
    with launch() as process:
        assert read_frame(process.stdout)[0] == 1
        process.stdin.write(HEADER.pack(1_048_577))
        process.stdin.flush()
        assert process.wait(timeout=2) != 0
        assert b"invalid IPC frame length" in process.stderr.read()


def test_three_instances_through_web_server(binary):
    servers = []
    threads = []

    def start(name, seeds=(), port=0):
        config = {"p2p": {"enabled": False, "rust": {
            "enabled": True, "binary": binary, "node_id": name,
            "seed_ports": list(seeds), "port": port,
        }}}
        server = build_server(MiniService(), config, BackupManager(config), port=0)
        servers.append(server)
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True)
        threads.append(worker)
        worker.start()

        def status():
            with urlopen(f"http://127.0.0.1:{server.server_port}/api/p2pstatus", timeout=4) as result:
                return json.load(result)["rust"]

        ready = status()
        assert ready["ready"], ready
        return server, status, ready["port"]

    def peers(status, *ports):
        state = status()
        return state["ready"] and {peer["port"] for peer in state["peers"]} == set(ports)

    try:
        b, b_status, b_port = start("B")
        _, a_status, a_port = start("A", [b_port])
        eventually(lambda: peers(a_status, b_port))
        c, c_status, c_port = start("C", [b_port])
        eventually(lambda: peers(c_status, a_port, b_port))
        eventually(lambda: peers(a_status, b_port, c_port))
        eventually(lambda: peers(b_status, a_port, c_port))
        crashed = c.RequestHandlerClass.api.rust_mesh._process
        crashed.kill()
        crashed.wait(timeout=2)
        eventually(lambda: not c_status()["ready"])
        eventually(lambda: peers(a_status, b_port))
        _, recovered, _ = start("C", [b_port], c_port)
        eventually(lambda: peers(recovered, a_port, b_port))
    finally:
        for server, worker in zip(servers, threads):
            server.shutdown()
            server.server_close()
            worker.join(timeout=2)


def test_peer_limit_and_invalid_version(binary):
    engine = RustMesh({"binary": binary, "node_id": "receiver"})
    engine.start()
    state = engine.status()
    assert state["ready"], state
    sockets = []

    def send_hello(peer, version=1):
        client = socket.create_connection(("127.0.0.1", state["port"]), timeout=2)
        sockets.append(client)
        peer_port = 40000 + peer if state["port"] != 40000 + peer else 41000 + peer
        packet = bytes([1, version, peer]) + bytes(31) + bytes(4) + peer_port.to_bytes(2, "big")
        client.sendall(HEADER.pack(len(packet)) + packet)
        return client

    try:
        invalid = send_hello(20, version=2)
        assert invalid.recv(64) == b""
        for peer in range(1, 10):
            client = send_hello(peer)
            if peer < 9:
                eventually(lambda: len(engine.status()["peers"]) == peer)
        with client.makefile("rb") as connection:
            connection.read()
        assert len(engine.status()["peers"]) == 8
        sockets[1].close()
        eventually(lambda: len(engine.status()["peers"]) == 7)
    finally:
        for client in sockets:
            client.close()
        engine.stop()
