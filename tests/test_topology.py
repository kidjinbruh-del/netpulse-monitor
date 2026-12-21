from types import SimpleNamespace

from netpulse.cluster_journal import JournalUnavailable
from netpulse.server import Api, CLUSTER_SETUP


def test_topology_uses_observations_and_labels_gateway_without_reply(monkeypatch):
    class RouteSocket:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def connect(self, _):
            pass

        def getsockname(self):
            return ("192.0.2.10", 43210)

    monkeypatch.setattr("netpulse.server.socket.socket", lambda *args: RouteSocket())
    rows = {
        "lan_devices": [
            {"ip": "192.0.2.20", "mac": "02:00:00:00:00:20", "alias": "Office",
             "last_seen": "2026-11-30T10:00:00"},
            {"ip": "192.0.2.40", "mac": "02:00:00:00:00:40"},
        ],
        "l2_ports": [
            {"mac": "02-00-00-00-00-20", "switch_ip": "192.0.2.30",
             "if_name": "Gi1/0/3", "timestamp": "2026-11-30T10:00:00"},
            {"mac": "02-00-00-00-00-99", "switch_ip": "192.0.2.30", "if_name": "Gi1/0/9"},
        ],
    }
    service = SimpleNamespace(
        infra=SimpleNamespace(gateway_ip=lambda: "192.0.2.1", device_list=lambda: [
            {"ip": "192.0.2.40", "name": "Inventory", "online": 0, "last_seen": "2026-11-29"},
        ]),
        db=SimpleNamespace(execute=lambda query, **_: next(data for table, data in rows.items() if table in query)),
    )
    api = object.__new__(Api)
    api.svc = service
    result = api.map({})
    devices = {node["id"]: node for node in result["nodes"]}
    assert devices["192.0.2.1"]["online"] is None
    assert devices["192.0.2.20"]["online"] is None
    assert devices["192.0.2.40"]["online"] is False
    assert devices["192.0.2.30"]["kind"] == "switch"
    assert result["links"] == [
        {"source": "192.0.2.10", "target": "192.0.2.1", "kind": "default_route"},
        {"source": "192.0.2.30", "target": "192.0.2.20", "kind": "bridge_fdb",
         "port": "Gi1/0/3", "observed_at": "2026-11-30T10:00:00"},
    ]


def test_cluster_status_reports_unconfigured_with_setup_hint():
    api = object.__new__(Api)
    api.svc = SimpleNamespace(journal=None)
    result = api.cluster_status({})
    assert result["ok"] is True
    assert result["configured"] is False
    assert result["state"] == "unconfigured"
    assert result["setup"] == CLUSTER_SETUP
    assert "NETPULSE_JOURNAL_GATEWAYS" in result["setup"]
    assert "NETPULSE_CLUSTER_JOURNAL_TOKEN" in result["setup"]


def test_cluster_status_enriches_gateway_response():
    response = {
        "ok": True, "configured": True, "leader": "node-a", "quorum": True,
        "telemetry": "primary", "nodes": [{"id": "node-a", "reachable": True}],
    }
    gateway = SimpleNamespace(
        origins=["https://gw-a.example", "https://gw-b.example"],
        request=lambda path: response,
    )
    api = object.__new__(Api)
    api.svc = SimpleNamespace(journal=SimpleNamespace(gateway=gateway))
    state = api.cluster_status({})
    assert state["configured"] is True
    assert state["state"] == "healthy"
    assert state["ok"] is True and state["quorum"] is True
    assert state["leader"] == "node-a" and state["telemetry"] == "primary"
    assert state["nodes"] == response["nodes"]
    assert state["gateways"] == gateway.origins
    assert state["gateway_count"] == 2
    assert state["checked_at"].endswith("Z")
    assert isinstance(state["latency_ms"], int) and state["latency_ms"] >= 0


def test_cluster_status_degrades_without_quorum():
    response = {
        "ok": False, "configured": True, "leader": None, "quorum": False,
        "telemetry": None, "nodes": [{"id": "node-a", "reachable": False}],
    }
    gateway = SimpleNamespace(
        origins=["https://gw-a.example"],
        request=lambda path: response,
    )
    api = object.__new__(Api)
    api.svc = SimpleNamespace(journal=SimpleNamespace(gateway=gateway))
    state = api.cluster_status({})
    assert state["state"] == "degraded"
    assert state["ok"] is False and state["quorum"] is False
    assert state["leader"] is None and state["telemetry"] is None
    assert state["nodes"] == response["nodes"]


def test_cluster_status_maps_gateway_failure_to_503():
    def reject(path):
        raise JournalUnavailable(401, "Шлюз отклонил запрос к журналу.")

    gateway = SimpleNamespace(origins=["https://gw-a.example"], request=reject)
    api = object.__new__(Api)
    api.svc = SimpleNamespace(journal=SimpleNamespace(gateway=gateway))
    status, body = api.cluster_status({})
    assert status == 503
    assert body["state"] == "unavailable"
    assert body["configured"] is True and body["ok"] is False
    assert body["quorum"] is False and body["leader"] is None
    assert body["gateways"] == ["https://gw-a.example"]
    assert "NETPULSE_CLUSTER_JOURNAL_TOKEN" in body["error"]


def test_cluster_status_hides_unexpected_gateway_errors_and_bad_payloads():
    def explode(path):
        raise RuntimeError("internal-secret-detail")

    gateway = SimpleNamespace(origins=["https://gw-a.example"], request=explode)
    api = object.__new__(Api)
    api.svc = SimpleNamespace(journal=SimpleNamespace(gateway=gateway))
    status, body = api.cluster_status({})
    assert status == 502 and body["state"] == "error"
    assert "internal-secret-detail" not in str(body)

    gateway.request = lambda path: {"unexpected": True}
    status, body = api.cluster_status({})
    assert status == 502 and body["state"] == "error"
    assert body["gateways"] == ["https://gw-a.example"]
