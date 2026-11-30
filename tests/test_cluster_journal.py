from datetime import datetime, timezone
import sqlite3
from types import SimpleNamespace

from netpulse.cluster_journal import JournalUnavailable, import_journal
from netpulse.journal import WorkJournal


class UnavailableGateway:
    def add(self, **kwargs):
        raise JournalUnavailable()

    def delete(self, entry_id):
        raise JournalUnavailable()


def test_cluster_write_cannot_fall_back_to_local_sqlite(monkeypatch):
    monkeypatch.delenv("NETPULSE_JOURNAL_GATEWAYS", raising=False)
    journal = WorkJournal(SimpleNamespace())
    journal.gateway = UnavailableGateway()
    assert journal.add("record", request_id="stable-operation-key")["status"] == 503
    assert journal.delete(1)["status"] == 503


def test_import_keeps_source_key_and_host_on_retry(tmp_path):
    db = tmp_path / "history.db"
    with sqlite3.connect(db) as connection:
        connection.executescript("""
            CREATE TABLE hosts (id INTEGER PRIMARY KEY, name TEXT);
            CREATE TABLE journal (id INTEGER PRIMARY KEY, timestamp TEXT, source TEXT,
                host_id INTEGER, user_name TEXT, text TEXT, minutes INTEGER);
            INSERT INTO hosts VALUES(8,'office');
            INSERT INTO journal VALUES(42,'2026-01-02T03:04:05.123456+02:00','manual',8,'operator','entry',3);
        """)
    calls = []

    class Gateway:
        def add(self, **entry):
            calls.append(entry)
            return {"ok": True}

    for _ in range(2):
        assert import_journal(Gateway(), db, "archive-main") == 1
    assert calls[0] == calls[1]
    assert calls[0]["request_id"] == "import-archive-main-42"
    assert calls[0]["host"] == "office"
    stamp = datetime.fromisoformat(calls[0]["timestamp"])
    assert stamp == datetime(2026, 1, 2, 1, 4, 5, 123456, tzinfo=timezone.utc)
