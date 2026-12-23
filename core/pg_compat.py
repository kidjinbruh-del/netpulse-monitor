"""PostgreSQL compatibility helpers for incremental SQLite -> PostgreSQL migration."""

import re


def sqlite_time_window_to_postgres(fragment: str) -> str:
    """Translate DatabaseManager.time_window output to PostgreSQL timestamp comparisons.

    Only translates explicit generated fragments. Existing `tz_naive` split and
    ISO8601 TEXT columns are preserved so application queries can remain stable.
    """
    pattern = re.compile(
        r"strftime\('%Y-%m-%dT%H:%M:%S','now'(?:,'localtime')?,\s*([^)]+)\)"
    )
    return pattern.sub(lambda match: f"(now() + interval {match.group(1)})", fragment)


def sqlite_pragma_user_version_to_postgres(version: int) -> str:
    return f"UPDATE schema_migrations SET version = {int(version)}"


def sqlite_placeholder_to_postgres(query: str) -> str:
    """Convert qmark placeholders to psycopg pyformat where safe.

    Literal '?' inside quoted SQL strings is not replaced.
    """
    output = []
    in_single = False
    in_double = False
    index = 0
    for char in query:
        if char == "'" and not in_double:
            in_single = not in_single
            output.append(char)
        elif char == '"' and not in_single:
            in_double = not in_double
            output.append(char)
        elif char == '?' and not in_single and not in_double:
            index += 1
            output.append(f"%({index})s")
        else:
            output.append(char)
    return ''.join(output)
