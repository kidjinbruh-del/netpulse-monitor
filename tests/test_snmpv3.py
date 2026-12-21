"""Contract tests for optional SNMPv3 support."""
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def test_snmpv3_helper_exported():
    from netpulse.infra import snmp_get_v3
    assert callable(snmp_get_v3)


def test_snmpv3_helper_rejects_missing_lib(monkeypatch):
    import netpulse.infra as infra

    monkeypatch.setattr(infra, "getCmd", None)
    try:
        infra.snmp_get_v3("192.0.2.1", "netpulse", "auth-secret", "priv-secret")
    except RuntimeError as e:
        assert "pysnmp" in str(e)
    else:
        raise AssertionError("missing pysnmp should raise")


def test_infra_import_does_not_emit_pysnmp_deprecation_warning():
    result = subprocess.run(
        [sys.executable, "-W", "error::RuntimeWarning", "-c", "import netpulse.infra"],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr


def test_snmpv3_uses_async_hlapi_and_formats_result(monkeypatch):
    import netpulse.infra as infra

    class FakeOid:
        def prettyPrint(self):
            return "1.3.6.1.2.1.1.5.0"

    class FakeValue:
        def prettyPrint(self):
            return "sw-core"

    class FakeTransport:
        created = False

        @classmethod
        async def create(cls, address, timeout=1.0):
            cls.created = True
            assert address == ("192.0.2.1", 161)
            assert timeout == 3.5
            return cls()

    async def fake_get(*args, **kwargs):
        return None, None, None, [(FakeOid(), FakeValue())]

    monkeypatch.setattr(infra, "UdpTransportTarget", FakeTransport)
    monkeypatch.setattr(infra, "getCmd", fake_get)
    monkeypatch.setattr(infra, "UsmUserData", lambda *a, **k: object())
    monkeypatch.setattr(infra, "SnmpEngine", lambda: object())
    monkeypatch.setattr(infra, "ContextData", lambda: object())
    monkeypatch.setattr(infra, "ObjectIdentity", lambda oid: oid)
    monkeypatch.setattr(infra, "ObjectType", lambda oid: oid)
    assert infra.snmp_get_v3("192.0.2.1", "netpulse", timeout=3.5) == (
        "1.3.6.1.2.1.1.5.0", "sw-core")
    assert FakeTransport.created is True


def test_snmpv3_supports_legacy_transport_constructor(monkeypatch):
    import netpulse.infra as infra

    class LegacyTransport:
        def __init__(self, address, timeout=1.0):
            assert address == ("192.0.2.1", 161)

    async def fake_get(*args, **kwargs):
        raise OSError("timeout")

    monkeypatch.setattr(infra, "UdpTransportTarget", LegacyTransport)
    monkeypatch.setattr(infra, "getCmd", fake_get)
    monkeypatch.setattr(infra, "UsmUserData", lambda *a, **k: object())
    monkeypatch.setattr(infra, "SnmpEngine", lambda: object())
    monkeypatch.setattr(infra, "ContextData", lambda: object())
    monkeypatch.setattr(infra, "ObjectIdentity", lambda oid: oid)
    monkeypatch.setattr(infra, "ObjectType", lambda oid: oid)
    assert infra.snmp_get_v3("192.0.2.1", "netpulse") == (None, "timeout")
