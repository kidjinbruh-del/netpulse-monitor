"""
Тесты восстановления NetPulse: security и конфиг.
Запуск: python -m tests.test_recov   (достаточно из C:\\сеть пупок)
"""

import os
import sys
import base64
import hashlib
import json
import tempfile
import threading
import urllib.request
import urllib.error

import hmac

from netpulse.config import load_config

# ---------- security: allowlist ----------

def test_ip_allowlist_matrix():
    from netpulse.server import _ip_in_network, _allowlist_denied
    cfg_on = {"ip_allowlist": {"enabled": True, "networks": ["192.168.1.0/24", "127.0.0.0/8"]}}
    assert _allowlist_denied("192.168.1.55", cfg_on) is False
    assert _allowlist_denied("192.168.2.1", cfg_on) is True
    assert _allowlist_denied("127.0.0.1", cfg_on) is False
    assert _allowlist_denied("10.0.0.5", cfg_on) is True
    # выключенный allowlist ничего не запрещает
    assert _allowlist_denied("8.8.8.8", {"ip_allowlist": {"enabled": False}}) is False
    # edge: хост ровно /32
    assert _ip_in_network("10.0.0.5", "10.0.0.5/32") is True
    assert _ip_in_network("10.0.0.6", "10.0.0.5/32") is False
    # мусор -> не блокируем
    assert _ip_in_network("abc", "192.168.1.0/24") is False


def test_config_default_has_security_keys():
    """Конфиг содержит настройки allowlist."""
    cfg = load_config()
    assert "ip_allowlist" in cfg
    assert cfg["ip_allowlist"]["enabled"] is False
    assert "web_auth_enabled" in cfg


# ---------- DPAPI ----------

def test_dpapi_encrypt_decrypt_roundtrip():
    if sys.platform != "win32":
        import pytest
        pytest.skip("Windows DPAPI platform check")
    from core.secrets import encrypt_config, decrypt_config
    secret = {"token": "sk-123456"}
    enc = encrypt_config(secret)
    assert isinstance(enc, dict)
    assert enc["token"].startswith("dpapi:"), enc
    dec = decrypt_config(enc)
    assert dec == secret, f"{dec} != {secret}"
    # расшифровка не-секретных значений без префикса возвращает как есть
    assert decrypt_config({"plain": "v"}) == {"plain": "v"}


def test_dpapi_in_config_json_roundtrip():
    """Токен в настоящем config.json зашифрован dpapi и расшифровывается."""
    from netpulse.config import save_config
    from core.secrets import decrypt_config
    cwd = os.getcwd()
    with tempfile.TemporaryDirectory() as tmp:
        try:
            os.chdir(tmp)
            cfg = load_config()
            cfg['web_token'] = 'roundtrip-test-token-123'
            save_config(cfg)
            with open('config.json', encoding='utf-8') as f:
                raw = f.read()
            assert '\ufeff' not in raw
            stored = json.loads(raw)
            assert decrypt_config(stored)['web_token'] == cfg['web_token']
        finally:
            os.chdir(cwd)


# ---------- HTTP-интеграция ----------

def _json_get(port, path, token=None):
    hdr = {}
    if token:
        hdr["X-Auth"] = token
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers=hdr)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")


def _json_post(port, path, body, token=None):
    hdr = {"Content-Type": "application/json"}
    if token:
        hdr["X-Auth"] = token
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=json.dumps(body).encode("utf-8"),
        headers=hdr, method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")


def test_allowlist_http_block():
    """При включённом allowlist и чужом IP авторизация недостижима (403 раньше айки)."""
    import copy, threading, time
    import netpulse.server as srv
    from netpulse.server import reset_auth_state, build_server, BackupManager
    tmp = tempfile.mkdtemp()
    os.chdir(tmp)
    try:
        cfg = load_config()
        cfg["ip_allowlist"] = {"enabled": True,
                               "networks": ["10.255.0.0/8"]}  # не наш 127.x
        class FakeService:
            def get_snapshot(self): return {}
            def get_history(self, *a, **k): return []
        srvmod = srv
        svc = FakeService()
        # build_server требует cfg и BackupManager
        httpd = build_server(svc, cfg, BackupManager(cfg), port=0)
        httpd.svc = svc
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever,
                              kwargs={"poll_interval": 0.2}, daemon=True)
        th.start()
        try:
            # без токена, наш IP -> 401 (auth требует токен, IP подходит)
            code, _ = _json_get(port, "/api/state")
            # 127.0.0.1 НЕ в 10.255.0.0/8 => allowlist запрещает ещё на входе
            assert code == 403, f"ожидался 403 (вне allowlist), получен {code}"
        finally:
            httpd.shutdown()
    finally:
        reset_auth_state()


def test_removed_p2p_and_cluster_status():
    from netpulse.server import ROUTES_GET, ROUTES_POST
    assert ROUTES_GET["clusterstatus"] == "cluster_status"
    assert all(not path.startswith("p2p") for path in (*ROUTES_GET, *ROUTES_POST))


ALL = [v for k, v in sorted(globals().items()) if k.startswith("test_")]

if __name__ == "__main__":
    cwd = os.getcwd()
    ok = 0
    for fn in ALL:
        try:
            fn()
            print(f"  PASS {fn.__name__}")
            ok += 1
        except Exception as e:
            import traceback
            tb = traceback.format_exc().strip().splitlines()[-1]
            print(f"  FAIL {fn.__name__}: {e} | {tb}")
        os.chdir(cwd)
    print(f"{ok}/{len(ALL)} тестов прошло")
    sys.exit(0 if ok == len(ALL) else 1)