"""Contract tests for optional SNMPv3 support."""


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
