"""T2: короткоживущие сессии за флагом auth.sessions_enabled."""
import json
import time

from tests.test_hardening import server
from tests.test_netpulse import _get, _post

DDL = """CREATE TABLE IF NOT EXISTS auth_sessions (
    token TEXT PRIMARY KEY, refresh_token TEXT,
    user TEXT, role TEXT, ip TEXT,
    expires_at REAL, refresh_expires_at REAL, created_at REAL)"""


def test_sessions_disabled_by_default():
    """Без флага поведение предыдущей версии сохранено: master-токен работает."""
    with server({"web_auth_enabled": True, "web_token": "master"}) as (_, base):
        code, body = _post(base + "/api/login", {"token": "master"})
        assert code == 200
        data = json.loads(body)
        assert data["ok"] is True and "access_token" not in data
        assert _get(base + "/api/state", {"X-Auth": "master"})[0] == 200


def test_session_login_refresh_and_logout():
    with server({"web_auth_enabled": True, "web_token": "master",
                 "auth": {"sessions_enabled": True}}) as (httpd, base):
        httpd.svc.db.execute(DDL)
        code, body = _post(base + "/api/login", {"token": "master"})
        assert code == 200, body
        data = json.loads(body)
        access = data["access_token"]
        refresh = data["refresh_token"]
        assert data["expires_at"] > time.time()

        assert _get(base + "/api/state", {"X-Auth": access})[0] == 200

        code, body = _post(base + "/api/refresh", {"refresh_token": refresh})
        assert code == 200, body
        rotated = json.loads(body)
        assert rotated["access_token"] != access
        assert _get(base + "/api/state", {"X-Auth": access})[0] == 401
        assert _get(base + "/api/state", {"X-Auth": rotated["access_token"]})[0] == 200

        code, body = _post(base + "/api/logout",
                           {"access_token": rotated["access_token"]})
        assert code == 200, body
        assert _get(base + "/api/state", {"X-Auth": rotated["access_token"]})[0] == 401


def test_expired_access_token_rejected():
    with server({"web_auth_enabled": True, "web_token": "master",
                 "auth": {"sessions_enabled": True}}) as (httpd, base):
        httpd.svc.db.execute(DDL)
        code, body = _post(base + "/api/login", {"token": "master"})
        data = json.loads(body)
        httpd.svc.db.execute(
            "UPDATE auth_sessions SET expires_at=? WHERE token=?",
            (time.time() - 1, data["access_token"]))
        assert _get(base + "/api/state", {"X-Auth": data["access_token"]})[0] == 401
