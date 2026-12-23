from core.database import DatabaseManager
from core.pg_dialect import translate_sql


def test_translate_time_window():
    fragment = DatabaseManager.time_window('timestamp', "'-1 day'")
    translated = translate_sql("SELECT * FROM traffic WHERE " + fragment)
    assert "to_char(" in translated
    assert "'localtime'" in translated
    assert "strftime(" not in translated


def test_translate_create_table():
    query = "CREATE TABLE traffic (id INTEGER PRIMARY KEY AUTOINCREMENT, speed REAL, bytes_in INTEGER)"
    translated = translate_sql(query)
    assert "BIGSERIAL PRIMARY KEY" in translated
    assert "DOUBLE PRECISION" in translated
    assert "BIGINT" in translated
    assert "AUTOINCREMENT" not in translated


def test_translate_placeholders_and_conflict():
    query = "INSERT OR IGNORE INTO sw_cve (product, version) VALUES (?, ?) ON CONFLICT DO NOTHING"
    translated = translate_sql(query)
    assert translated.startswith("INSERT INTO")
    assert "%(1)s" in translated
    assert "%(2)s" in translated


def test_database_manager_selects_sqlite_by_default():
    from core.database import DatabaseManager
    import core.database as module

    old_backend = module.os.environ.get('NETPULSE_DB_BACKEND')
    module.os.environ.pop('NETPULSE_DB_BACKEND', None)
    try:
        db = DatabaseManager(':memory:')
        assert db.backend == 'sqlite'
        db.close()
    finally:
        if old_backend is not None:
            module.os.environ['NETPULSE_DB_BACKEND'] = old_backend


def test_database_manager_selects_postgres_from_dsn():
    from core.database import DatabaseManager

    db = DatabaseManager('postgresql://netpulse:placeholder@127.0.0.1:5432/netpulse', pool_size=1)
    try:
        assert db.backend == 'postgresql'
    finally:
        db.close()


def test_translate_sqlite_metadata():
    assert "information_schema.tables" in translate_sql(
        "SELECT name FROM sqlite_master WHERE type='table'")
    assert translate_sql("PRAGMA user_version") == "SELECT 1"
