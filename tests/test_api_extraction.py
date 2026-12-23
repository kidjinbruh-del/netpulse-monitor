from types import SimpleNamespace

from netpulse.api.health import health_routes
from netpulse.api.auth import auth_routes
from netpulse.api.backup import backup_routes
from netpulse.api.settings import settings_routes


def test_health_adapter_contract():
    assert set(health_routes) == {"health", "meta", "selftest"}
    assert callable(health_routes["health"])


def test_health_adapter_calls_health_report():
    api = SimpleNamespace(svc=SimpleNamespace(
        db=SimpleNamespace(execute=lambda *a, **k: [{"ok": 1}]),
        get_snapshot=lambda: {"uptime": 1, "ts": __import__("time").time()},
        cfg={"web_auth_enabled": True, "web_host": "127.0.0.1", "mikrotik": {"enabled": False}},
    ))
    result = health_routes["health"](api, {})
    assert isinstance(result, dict)
    assert "status" in result


def test_meta_adapter_preserves_api_meta():
    api = SimpleNamespace(meta=lambda _q: {"app": "NetPulse 2.9.0"}, meta_legacy=lambda _q: {"app": "NetPulse 2.9.0"})
    assert health_routes["meta"](api, {}) == {"app": "NetPulse 2.9.0"}


def test_extracted_adapter_groups_present():
    assert set(auth_routes) == {"refresh", "logout", "sessions", "sessionsrevoke"}
    assert set(settings_routes) == {"settings_get", "settings_post"}
    assert set(backup_routes) == {"run", "job", "verify", "list", "status"}


def test_adapter_fallbacks_are_safe():
    api = SimpleNamespace()
    assert auth_routes["refresh"](api, {})[0] == 501
    assert auth_routes["sessions"](api, {}) == {"sessions": []}
    assert settings_routes["settings_post"](api, {})[0] == 501
    assert backup_routes["run"](api, {})[0] == 501
    assert backup_routes["list"](api, {}) == {"backups": []}


def test_selftest_adapter_preserves_api_selftest():
    api = SimpleNamespace(selftest=lambda _q: {"ok": True}, selftest_legacy=lambda _q: {"ok": True})
    assert health_routes["selftest"](api, {}) == {"ok": True}
