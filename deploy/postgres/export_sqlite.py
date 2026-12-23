#!/usr/bin/env python3
import argparse
import json
import sqlite3
from pathlib import Path

DEFAULT_TABLES = (
    'traffic', 'pings', 'traces', 'alerts', 'security_log',
    'ai_predictions', 'auth_blocks', 'auth_sessions',
)


def export_database(source: Path, destination: Path, tables=DEFAULT_TABLES):
    source = source.resolve()
    destination = destination.resolve()
    if not source.is_file():
        raise FileNotFoundError(source)

    connection = sqlite3.connect(source)
    connection.row_factory = sqlite3.Row
    payload = {}
    try:
        available = {
            row['name'] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")
        }
        for table in tables:
            if table not in available:
                payload[table] = []
                continue
            rows = connection.execute(f'SELECT * FROM "{table}"').fetchall()
            payload[table] = [dict(row) for row in rows]
    finally:
        connection.close()

    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
    return destination, {table: len(rows) for table, rows in payload.items()}


def main():
    parser = argparse.ArgumentParser(description='Export NetPulse SQLite tables for PostgreSQL migration')
    parser.add_argument('--source', type=Path, default=Path('network_stats.db'))
    parser.add_argument('--output', type=Path, default=Path('deploy/postgres/export.json'))
    args = parser.parse_args()
    destination, counts = export_database(args.source, args.output)
    print(json.dumps({'output': str(destination), 'counts': counts}, ensure_ascii=False))


if __name__ == '__main__':
    main()
