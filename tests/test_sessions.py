"""T2: короткоживущие сессии за флагом auth.sessions_enabled."""
import json
import time
import urllib.request
import urllib.error

from tests.test_hardening import server
from tests.test_netpulse import _get, _post

DDL = """CREATE TABLE IF NOT EXISTS auth_sessions (
    token TEXT PRIMARY KEY, refresh_token TEXT,
    user TEXT, role TEXT, ip TEXT,
    expires_at REAL, refresh_expires_at REAL, created_at REAL,
    csrf_token TEXT)"""


def _post_raw(url, body, headers=None):
    """POST с возвратом полного ответа включая заголовки."""
    h = {"Content-Type": "application/json"}
    h.update(headers or {})
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"),
                                 headers=h, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8"), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8"), dict(e.headers)


def _get_cookie_header(headers):
    return headers.get("Set-Cookie") or headers.get("set-cookie") or ""


def test_sessions_disabled_by_default():
    """Без флага поведение предыдущей версии сохранено: master-токен работает."""
    with server({"web_auth_enabled": True, "web_token": "master"}) as (_, base):
        code, body, hdrs = _post_raw(base + "/api/login", {"token": "master"})
        assert code == 200
        data = json.loads(body)
        assert data["ok"] is True and "access_token" not in data
        assert _get(base + "/api/state", {"X-Auth": "master"})[0] == 200


def test_session_login_refresh_and_logout():
    with server({"web_auth_enabled": True, "web_token": "master",
                 "auth": {"sessions_enabled": True}}) as (httpd, base):
        httpd.svc.db.execute(DDL)
        code, body, hdrs = _post_raw(base + "/api/login", {"token": "master"})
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

        code, body, hdrs = _post_raw(base + "/api/logout",
                                     {"access_token": rotated["access_token"],
                                      "refresh_token": refresh})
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


def test_session_cookie_has_security_flags():
    """Сессионная кука при логине: HttpOnly, SameSite=Lax, Path=/, Max-Age>0."""
    with server({"web_auth_enabled": True, "web_token": "master",
                 "auth": {"sessions_enabled": True}}) as (httpd, base):
        httpd.svc.db.execute(DDL)
        code, body, hdrs = _post_raw(base + "/api/login", {"token": "master"})
        assert code == 200, body
        cookie = _get_cookie_header(hdrs)
        assert cookie, "Set-Cookie заголовок отсутствует при логине"
        lower = cookie.lower()
        assert "httponly" in lower, f"HttpOnly отсутствует: {cookie}"
        assert "samesite=lax" in lower, f"SameSite=Lax отсутствует: {cookie}"
        assert "path=/" in lower, f"Path=/ отсутствует: {cookie}"
        assert "max-age=" in lower, f"Max-Age отсутствует: {cookie}"
        # Secure по умолчанию выключен (HTTP без TLS)
        assert "secure" not in lower, f"Secure не должен быть при HTTP: {cookie}"


def test_session_cookie_logout_clears():
    """При logout сервер отправляет Set-Cookie с Max-Age=0 (удаление куки)."""
    with server({"web_auth_enabled": True, "web_token": "master",
                 "auth": {"sessions_enabled": True}}) as (httpd, base):
        httpd.svc.db.execute(DDL)
        code, body, hdrs = _post_raw(base + "/api/login", {"token": "master"})
        assert code == 200, body
        data = json.loads(body)
        rotated_access = data["access_token"]
        rotated_refresh = data["refresh_token"]

        code, body, hdrs = _post_raw(base + "/api/logout",
                                     {"access_token": rotated_access,
                                      "refresh_token": rotated_refresh})
        assert code == 200, body
        cookie = _get_cookie_header(hdrs)
        assert cookie, "Set-Cookie заголовок отсутствует при logout"
        lower = cookie.lower()
        assert "max-age=0" in lower, f"Max-Age=0 отсутствует при logout: {cookie}"
        assert "path=/" in lower, f"Path=/ отсутствует при logout: {cookie}"


def test_refresh_rotates_refresh_and_csrf_tokens():
    with server({"web_auth_enabled": True, "web_token": "master",
                 "auth": {"sessions_enabled": True}}) as (httpd, base):
        httpd.svc.db.execute(DDL)
        code, body, _ = _post_raw(base + "/api/login", {"token": "master"})
        assert code == 200
        login = json.loads(body)
        old_refresh = login["refresh_token"]
        old_csrf = login["csrf_token"]

        code, body = _post(base + "/api/refresh", {"refresh_token": old_refresh})
        assert code == 200
        rotated = json.loads(body)
        assert rotated["refresh_token"] != old_refresh
        assert rotated["csrf_token"] != old_csrf

        code, body = _post(base + "/api/refresh", {"refresh_token": old_refresh})
        assert code == 401


def test_sessions_revoke_all_for_current_user():
    with server({"web_auth_enabled": True, "web_token": "master",
                 "auth": {"sessions_enabled": True}}) as (httpd, base):
        httpd.svc.db.execute(DDL)
        code, body, hdrs = _post_raw(base + "/api/login", {"token": "master"})
        assert code == 200
        login = json.loads(body)
        csrf = login["csrf_token"]
        cookie = _get_cookie_header(hdrs)

        code, body, _ = _post_raw(base + "/api/sessionsrevoke", {},
                                  {"Cookie": cookie, "X-CSRF-Token": csrf})
        assert code == 200

        code, body, _ = _post_raw(base + "/api/refresh", {
            "refresh_token": login["refresh_token"]}, {"Cookie": cookie})
        assert code == 401


def test_login_returns_csrf_token():
    """При логине с включёнными сессиями возвращается csrf_token в JSON."""
    with server({"web_auth_enabled": True, "web_token": "master",
                 "auth": {"sessions_enabled": True}}) as (httpd, base):
        httpd.svc.db.execute(DDL)
        code, body, _ = _post_raw(base + "/api/login", {"token": "master"})
        assert code == 200, body
        data = json.loads(body)
        assert "csrf_token" in data, f"csrf_token отсутствует в ответе логина: {data}"
        assert isinstance(data["csrf_token"], str) and len(data["csrf_token"]) > 0


def test_csrf_required_for_session_mutation():
    """POST через сессионную куку без X-CSRF-Token -> 403."""
    with server({"web_auth_enabled": True, "web_token": "master",
                 "auth": {"sessions_enabled": True}}) as (httpd, base):
        httpd.svc.db.execute(DDL)
        code, body, hdrs = _post_raw(base + "/api/login", {"token": "master"})
        assert code == 200, body
        cookie = _get_cookie_header(hdrs)
        assert cookie, "Set-Cookie отсутствует при логине"

        # POST с сессионной кукой, без X-CSRF-Token -> 403
        code, body, _ = _post_raw(base + "/api/alertsack", {},
                                  {"Cookie": cookie})
        assert code == 403, f"ожидался 403 без X-CSRF-Token, получен {code}: {body}"
        assert "csrf" in body.lower(), f"ожидалась ошибка csrf, получено: {body}"


def test_csrf_valid_token_allowed():
    """POST через сессионную куку с правильным X-CSRF-Token -> 200."""
    with server({"web_auth_enabled": True, "web_token": "master",
                 "auth": {"sessions_enabled": True}}) as (httpd, base):
        httpd.svc.db.execute(DDL)
        code, body, hdrs = _post_raw(base + "/api/login", {"token": "master"})
        assert code == 200, body
        data = json.loads(body)
        cookie = _get_cookie_header(hdrs)
        csrf_token = data["csrf_token"]

        # POST с сессионной кукой + X-CSRF-Token -> 200
        code, body, _ = _post_raw(base + "/api/alertsack", {},
                                  {"Cookie": cookie,
                                   "X-CSRF-Token": csrf_token})
        assert code == 200, f"ожидался 200 с X-CSRF-Token, получен {code}: {body}"


def test_csrf_not_required_for_x_auth():
    """POST с X-Auth (не сессия) не требует X-CSRF-Token."""
    with server({"web_auth_enabled": True, "web_token": "master",
                 "auth": {"sessions_enabled": True}}) as (httpd, base):
        httpd.svc.db.execute(DDL)
        # X-Auth с master-токеном, без cookie, без X-CSRF-Token -> 200
        code, body, _ = _post_raw(base + "/api/alertsack", {},
                                  {"X-Auth": "master"})
        assert code == 200, f"ожидался 200 с X-Auth без X-CSRF-Token, получен {code}: {body}"


def test_csrf_invalid_token_rejected():
    """POST через сессионную куку с неверным X-CSRF-Token -> 403."""
    with server({"web_auth_enabled": True, "web_token": "master",
                 "auth": {"sessions_enabled": True}}) as (httpd, base):
        httpd.svc.db.execute(DDL)
        code, body, hdrs = _post_raw(base + "/api/login", {"token": "master"})
        assert code == 200, body
        cookie = _get_cookie_header(hdrs)

        # POST с сессионной кукой + неверный X-CSRF-Token -> 403
        code, body, _ = _post_raw(base + "/api/alertsack", {},
                                  {"Cookie": cookie,
                                   "X-CSRF-Token": "wrong-token"})
        assert code == 403, f"ожидался 403 с неверным X-CSRF-Token, получен {code}: {body}"
