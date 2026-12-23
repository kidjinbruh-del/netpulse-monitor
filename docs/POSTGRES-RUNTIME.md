# PostgreSQL runtime (optional)

## Enable

Set one of:

```text
NETPULSE_DB_BACKEND=postgresql
NETPULSE_PG_DSN=postgresql://user:password@host:5432/netpulse
```

or pass a `postgresql://...` DSN as `db_path` to `DatabaseManager`.

If unset, SQLite remains the active backend.

## Schema

- Docker profile: `docker compose --profile enterprise up -d postgres`
- Secret generator: `python deploy/postgres/init_secrets.py`
- Initial schema: `deploy/postgres/init.sql`
- Alembic config: `alembic.ini`

## Migration export

```text
python deploy/postgres/export_sqlite.py --source network_stats.db --output deploy/postgres/export.json
```

## Compatibility layer

`core/pg_dialect.py` translates common SQLite constructs:

- `PRAGMA` and `sqlite_master` metadata
- `strftime`/`datetime('now', ...)` expressions
- `INTEGER PRIMARY KEY AUTOINCREMENT`
- `INSERT OR IGNORE` / `INSERT OR REPLACE`
- `?` placeholders to named psycopg parameters

## Known limits

Some modules still contain SQLite-specific statements that need dialect coverage before production cutover. Test both backends with full suites before switching production deployments.
