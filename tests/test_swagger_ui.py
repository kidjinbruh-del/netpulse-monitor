"""Swagger UI must work offline from bundled assets without external CDN."""
import json
import os
from pathlib import Path
import urllib.request

from netpulse.server import reset_auth_state
from tests.test_netpulse import _start_server, _get

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "netpulse" / "web" / "vendor" / "swagger-ui"
ASSETS = ("swagger-ui.css", "swagger-ui-bundle.js", "swagger-ui-standalone-preset.js")


def test_swagger_ui_assets_are_bundled_locally():
    for name in ASSETS:
        path = VENDOR / name
        assert path.is_file(), name
        assert path.stat().st_size > 1000, name
    assert (VENDOR / "LICENSE").is_file()


def test_swagger_ui_serves_local_assets_with_self_csp():
    cwd = os.getcwd()
    httpd, port, _ = _start_server()
    try:
        base = f"http://127.0.0.1:{port}"
        with urllib.request.urlopen(base + "/api/docs", timeout=5) as response:
            body = response.read().decode("utf-8")
            csp = response.headers.get("Content-Security-Policy", "")
        assert "unpkg.com" not in body
        assert "https://" not in body
        assert "default-src 'self'" in csp
        assert "unpkg" not in csp
        for name in ASSETS:
            assert f"/vendor/swagger-ui/{name}" in body
            code, payload = _get(base + "/vendor/swagger-ui/" + name)
            assert code == 200 and len(payload) > 1000, name
        code, payload = _get(base + "/api/swagger")
        assert code == 200
        spec = json.loads(payload)
        assert spec["openapi"] == "3.0.3"
        assert "/api/settings" in spec["paths"]
    finally:
        httpd.shutdown()
        httpd.server_close()
        os.chdir(cwd)
        reset_auth_state()
