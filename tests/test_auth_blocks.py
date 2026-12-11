"""T3: персистентная защита от брутфорса."""
import sys

import netpulse.server as srv

from core.database import DatabaseManager


def test_auth_blocks_persist_across_restart(tmp_path):
    path = str(tmp_path / "auth.db")
    srv.reset_auth_state()
    db = DatabaseManager(path)
    for _ in range(srv.AUTH_MAX_FAILS):
        srv._auth_fail("10.0.0.9", "/api/login", "LOGIN", db)
    assert srv._auth_blocked("10.0.0.9", db) > 0
    db.close()

    # Имитация перезапуска процесса: новый DatabaseManager, память очищена.
    srv.reset_auth_state()
    db2 = DatabaseManager(path)
    assert srv._auth_blocked("10.0.0.9", db2) > 0

    srv._auth_clear("10.0.0.9", db2)
    assert srv._auth_blocked("10.0.0.9", db2) == 0
    rows = db2.execute("SELECT * FROM auth_blocks", fetch=True)
    assert rows == []
    db2.close()


def test_auth_fail_memory_fallback():
    """Без БД логика не ломается (юнит-тесты сервера)."""
    srv.reset_auth_state()
    for _ in range(srv.AUTH_MAX_FAILS):
        srv._auth_fail("10.0.0.8", "/api/state", "GET")
    assert srv._auth_blocked("10.0.0.8") > 0
    srv.reset_auth_state()
    assert srv._auth_blocked("10.0.0.8") == 0


def test_auth_blocks_table_created(tmp_path):
    db = DatabaseManager(str(tmp_path / "t.db"))
    cols = [r["name"] for r in db.execute("PRAGMA table_info(auth_blocks)", fetch=True)]
    assert {"ip", "fails", "blocked_until"} <= set(cols), cols
    db.close()
