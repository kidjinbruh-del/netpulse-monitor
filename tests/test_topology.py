from types import SimpleNamespace

from netpulse.server import Api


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


def test_cluster_status_passes_gateway_state_or_reports_unconfigured():
    api = object.__new__(Api)
    api.svc = SimpleNamespace(journal=None)
    assert api.cluster_status({}) == {"ok": True, "configured": False}
    state = {"ok": True, "configured": True, "leader": "node-a", "quorum": True}
    api.svc.journal = SimpleNamespace(gateway=SimpleNamespace(request=lambda path: state))
    assert api.cluster_status({}) == state
