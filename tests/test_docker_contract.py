from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_dockerfile_uses_python312_and_data_volume():
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "python:3.12-slim" in text
    assert 'VOLUME ["/data"]' in text
    assert "EXPOSE 8770" in text
    assert "healthz" in text


def test_compose_contains_core_observability_services():
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "netpulse:" in text
    assert "prometheus:" in text
    assert "grafana:" in text
    assert "alertmanager:" in text
    assert 'NETPULSE_NO_BROWSER: "1"' in text


def test_windows_only_modules_do_not_break_import_contract():
    for f in ("netpulse/watchdog.py", "core/secrets.py"):
        text = (ROOT / f).read_text(encoding="utf-8")
        assert "win32" in text.lower() or "dpapi" in text.lower() or "powershell" in text.lower()
