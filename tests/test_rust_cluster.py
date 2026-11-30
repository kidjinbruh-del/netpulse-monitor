"""Exercise the cluster against NetPulse servers with independent state."""
import concurrent.futures
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import threading
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from netpulse.cluster_client import ClusterUnavailable, read_snapshot
from netpulse.server import BackupManager, build_server
from tests.test_netpulse import MiniService


CLIENT_TOKEN = "client-token-for-cluster-integration"
UPSTREAM_TOKEN = "upstream-token-for-cluster-integration"


@pytest.fixture
def cluster_binary():
    configured = os.environ.get("NP_RUST_CLUSTER_BINARY")
    if not configured:
        pytest.skip("Build netpulse-cluster and set NP_RUST_CLUSTER_BINARY")
    binary = Path(configured).resolve()
    assert binary.is_file()
    return binary


def eventually(condition, timeout=15):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        try:
            result = condition()
            if result:
                return result
        except OSError:
            pass
        time.sleep(.05)
    pytest.fail("Cluster state did not converge")


class Source(MiniService):
    def __init__(self, name):
        super().__init__()
        self.name = name
        self.stale = False

    def get_snapshot(self):
        return {**self.snapshot, "source": self.name, "ts": time.time() - (25 if self.stale else 0)}


class Backend:
    def __init__(self, name, context=None):
        self.source = Source(name)
        self.token = f"{UPSTREAM_TOKEN}-{name}"
        config = {"p2p": {"enabled": False}, "web_auth_enabled": True,
                  "web_token": "fixture-admin",
                  "web_users": [{"name": "Cluster viewer", "token": self.token, "role": "viewer"}]}
        self.source.cfg = config
        self.source.db = MiniService._MiniDB()
        self.server = build_server(self.source, config, BackupManager(config), port=0)
        if context:
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        scheme = "https" if context else "http"
        self.url = f"{scheme}://127.0.0.1:{self.server.server_port}"
        self.worker = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": .05}, daemon=True)
        self.worker.start()

    def close(self):
        if self.worker.is_alive():
            self.server.shutdown()
            self.worker.join(timeout=2)
        self.server.server_close()


class Gateway:
    def __init__(self, binary, primary, standby, ca=None):
        env = {**os.environ, "NETPULSE_CLUSTER_BIND": "127.0.0.1:0",
               "NETPULSE_CLUSTER_PRIMARY": primary.url, "NETPULSE_CLUSTER_STANDBY": standby.url,
               "NETPULSE_CLUSTER_PRIMARY_TOKEN": primary.token,
               "NETPULSE_CLUSTER_STANDBY_TOKEN": standby.token,
               "NETPULSE_CLUSTER_CLIENT_TOKEN": CLIENT_TOKEN}
        env.pop("NETPULSE_CLUSTER_CA", None)
        if ca:
            env["NETPULSE_CLUSTER_CA"] = str(ca)
        self.proc = subprocess.Popen([str(binary)], env=env, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True)
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                pending = executor.submit(self.proc.stdout.readline)
                try:
                    line = pending.result(timeout=10)
                except concurrent.futures.TimeoutError:
                    self.proc.kill()
                    raise
            if not line.startswith("NetPulse cluster on "):
                raise RuntimeError(self.proc.stderr.read())
            self.url = "http://" + line.strip().rsplit(" ", 1)[1]
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.proc.poll() is None:
            self.proc.terminate()
        self.proc.communicate(timeout=5)

    def get(self, path="/api/state", token=CLIENT_TOKEN, method="GET"):
        request = Request(self.url + path, method=method,
                          headers={} if token is None else {"Authorization": "Bearer " + token})
        try:
            with urlopen(request, timeout=2) as response:
                return response.status, response.headers, json.load(response)
        except HTTPError as error:
            with error:
                return error.code, error.headers, None


def test_hot_standby_and_redundant_gateway(cluster_binary):
    primary = Backend("A")
    standby = Backend("B")
    a = b = None
    try:
        a = Gateway(cluster_binary, primary, standby)
        b = Gateway(cluster_binary, primary, standby)
        assert a.get("/healthz", token=None)[0] == 200
        assert a.get(token=None)[0] == 401
        assert a.get(method="POST")[0] == 405
        assert a.get("/api/journal")[0] == 404

        def shown(gateway, backend, source):
            status, headers, sample = gateway.get()
            return (status == 200 and headers.get("X-NetPulse-Backend") == backend
                    and headers.get("Cache-Control") == "no-store" and sample["source"] == source)

        eventually(lambda: shown(a, "primary", "A") and shown(b, "primary", "A"))
        primary.source.stale = True
        eventually(lambda: shown(a, "standby", "B") and shown(b, "standby", "B"))
        primary.source.stale = False
        eventually(lambda: shown(a, "primary", "A") and shown(b, "primary", "A"))
        lost_at = time.monotonic()
        primary.close()
        eventually(lambda: shown(a, "standby", "B"), timeout=5)
        assert time.monotonic() - lost_at < 5
        a.close()
        assert read_snapshot([a.url, b.url], CLIENT_TOKEN)["source"] == "B"
        standby.close()
        eventually(lambda: b.get("/readyz", token=None)[0] == 503)
        assert b.get()[0] == 503
        with pytest.raises(ClusterUnavailable):
            read_snapshot([b.url], CLIENT_TOKEN)
    finally:
        for gateway in (a, b):
            if gateway:
                gateway.close()
        primary.close()
        standby.close()


def test_backend_tls_uses_configured_ca(cluster_binary, tmp_path):
    openssl = os.environ.get("NP_TEST_OPENSSL") or shutil.which("openssl")
    if not openssl:
        pytest.skip("Test TLS certificates require OpenSSL CLI")
    ca, ca_key = tmp_path / "ca.pem", tmp_path / "ca.key"
    cert, key, csr = [tmp_path / f"server.{suffix}" for suffix in ("pem", "key", "csr")]
    conf = tmp_path / "server.ext"
    conf.write_text("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n", encoding="ascii")

    def generate(*args):
        subprocess.run([openssl, *map(str, args)], cwd=tmp_path, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    generate("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj",
             "/CN=NetPulse Lab CA", "-addext", "basicConstraints=critical,CA:TRUE",
             "-keyout", ca_key, "-out", ca)
    generate("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj",
             "/CN=NetPulse Lab Backend", "-keyout", key, "-out", csr)
    generate("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial",
             "-days", "1", "-extfile", conf, "-out", cert)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    a = Backend("TLS-A", context)
    b = Backend("TLS-B", context)
    trusted = untrusted = None
    try:
        untrusted = Gateway(cluster_binary, a, b)
        trusted = Gateway(cluster_binary, a, b, ca=ca)
        eventually(lambda: trusted.get()[0] == 200)
        assert trusted.get()[2]["source"] == "TLS-A"
        assert untrusted.get()[0] == 503
    finally:
        for gateway in (trusted, untrusted):
            if gateway:
                gateway.close()
        a.close()
        b.close()
