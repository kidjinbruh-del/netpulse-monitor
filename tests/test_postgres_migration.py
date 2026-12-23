from pathlib import Path

from core.database import DatabaseManager
from core.pg_compat import (
    sqlite_placeholder_to_postgres,
    sqlite_pragma_user_version_to_postgres,
    sqlite_time_window_to_postgres,
)

ROOT = Path(__file__).resolve().parents[1]


def test_time_window_translation_keeps_tz_split():
    fragment = DatabaseManager.time_window('timestamp', "'-1 day'")
    translated = sqlite_time_window_to_postgres(fragment)
    assert "tz_naive = 0" in translated
    assert "tz_naive = 1" in translated
    assert "strftime(" not in translated
    assert "interval '-1 day'" in translated


def test_placeholder_translation_ignores_quoted_question_marks():
    query = "SELECT '?' FROM traffic WHERE speed > ? AND id = ?"
    assert sqlite_placeholder_to_postgres(query) == (
        "SELECT '?' FROM traffic WHERE speed > %(1)s AND id = %(2)s"
    )


def test_alembic_migration_contract():
    assert (ROOT / 'alembic.ini').is_file()
    assert (ROOT / 'migrations' / 'env.py').is_file()
    initial = (ROOT / 'migrations' / 'versions' / '0001_initial_schema.py').read_text(encoding='utf-8')
    assert "revision = '0001_initial'" in initial
    assert 'deploy/postgres/init.sql' in initial
    assert sqlite_pragma_user_version_to_postgres(3) == 'UPDATE schema_migrations SET version = 3'
