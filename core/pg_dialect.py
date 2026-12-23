"""SQL dialect adapter for optional PostgreSQL runtime.

The application keeps writing SQLite-style SQL while PostgreSQL is enabled.
Translation is deterministic and covered by contract tests.
"""

import re

from core.pg_compat import sqlite_placeholder_to_postgres


def translate_sql(query: str) -> str:
    text = query.strip()
    upper = text.upper()

    if upper.startswith("PRAGMA "):
        return "SELECT 1"

    if "SQLITE_MASTER" in upper:
        if "TYPE='TABLE'" in upper.replace('"', "'") or 'TYPE="TABLE"' in upper:
            return (
                "SELECT table_name AS name FROM information_schema.tables "
                "WHERE table_schema = current_schema()"
            )
        if "TYPE='INDEX'" in upper.replace('"', "'") or 'TYPE="INDEX"' in upper:
            return (
                "SELECT indexname AS name FROM pg_indexes "
                "WHERE schemaname = current_schema()"
            )
        return "SELECT 1 WHERE false"

    if upper.startswith("VACUUM"):
        return "VACUUM"

    # SQLite datetime('now', ...) and strftime(...) time expressions.
    text = re.sub(
        r"datetime\('now','localtime',\s*([^)]+)\)",
        lambda m: f"(now() AT TIME ZONE 'localtime' + interval {m.group(1)})",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(
        r"datetime\('now',\s*([^)]+)\)",
        lambda m: f"(now() + interval {m.group(1)})",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(
        r"strftime\('%Y-%m-%dT%H:%M:%S','now','localtime',\s*([^)]+)\)",
        lambda m: f"to_char(now() AT TIME ZONE 'localtime' + interval {m.group(1)}, 'YYYY-MM-DD\"T\"HH24:MI:SS')",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(
        r"strftime\('%Y-%m-%dT%H:%M:%S','now',\s*([^)]+)\)",
        lambda m: f"to_char(now() + interval {m.group(1)}, 'YYYY-MM-DD\"T\"HH24:MI:SS')",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(
        r"strftime\('%Y-%m-%dT%H:%M:%S','now','localtime'\)",
        "to_char(now() AT TIME ZONE 'localtime', 'YYYY-MM-DD\"T\"HH24:MI:SS')",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(
        r"strftime\('%Y-%m-%dT%H:%M:%S','now'\)",
        "to_char(now(), 'YYYY-MM-DD\"T\"HH24:MI:SS')",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(
        r"strftime\('(%Y[^']*)',\s*timestamp\)",
        lambda m: "to_char(timestamp, '" + m.group(1)
        .replace('%Y', 'YYYY').replace('%m', 'MM').replace('%d', 'DD')
        .replace('%H', 'HH24').replace('%M', 'MI') + "')",
        text,
    )

    # CREATE TABLE SQLite type normalization.
    text = text.replace('INTEGER PRIMARY KEY AUTOINCREMENT', 'BIGSERIAL PRIMARY KEY')
    text = text.replace('INTEGER PRIMARY KEY', 'BIGINT PRIMARY KEY')
    text = re.sub(r'\bINTEGER\b', 'BIGINT', text)
    text = re.sub(r'\bREAL\b', 'DOUBLE PRECISION', text)

    text = text.replace('INSERT OR IGNORE INTO', 'INSERT INTO')
    text = text.replace('INSERT OR REPLACE INTO', 'INSERT INTO')

    # Convert placeholder '?' to psycopg named positional placeholders.
    return sqlite_placeholder_to_postgres(text)
