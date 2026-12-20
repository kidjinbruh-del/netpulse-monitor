"""P2: остаточный localtime должен быть либо явно legacy-совместимым, либо UTC."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_core_p2_modules_import_database_manager():
    for f in ("netpulse/backupwatch.py", "netpulse/journal.py", "netpulse/metrics.py"):
        text = (ROOT / f).read_text(encoding="utf-8")
        assert "DatabaseManager" in text


def test_no_raw_localtime_sql_in_ui_modules():
    for f in ("ui/main_window.py", "ui/stats_window.py"):
        text = (ROOT / f).read_text(encoding="utf-8")
        assert "datetime('now','localtime'" not in text


def test_openapi_and_docker_contracts_exist():
    assert (ROOT / "Dockerfile").exists()
    assert (ROOT / "docker-compose.yml").exists()
    text = (ROOT / "netpulse/server.py").read_text(encoding="utf-8")
    assert "/api/docs" in text
