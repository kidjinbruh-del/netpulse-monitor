"""Создать локальные файлы секретов для Docker Compose.

Файлы лежат в deploy/observability/secrets/ и исключены из Git.
Уже существующие файлы без --force не перезаписываются.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import secrets
import sys

HERE = Path(__file__).resolve().parent
DEFAULT_DIR = HERE / "secrets"
SPECS = (
    ("netpulse_metrics_token.txt", 48),
    ("netpulse_alertmanager_token.txt", 48),
    ("grafana_admin_password.txt", 32),
)


def generate(secrets_dir=DEFAULT_DIR, force=False):
    secrets_dir = Path(secrets_dir)
    secrets_dir.mkdir(parents=True, exist_ok=True)
    results = []
    for name, nbytes in SPECS:
        path = secrets_dir / name
        if path.exists() and not force:
            results.append((name, "exists", path))
            continue
        path.write_text(secrets.token_urlsafe(nbytes), encoding="ascii")
        try:
            path.chmod(0o600)
        except OSError:
            pass
        results.append((name, "created", path))
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", type=Path, default=DEFAULT_DIR,
                        help="каталог для файлов секретов")
    parser.add_argument("--force", action="store_true",
                        help="перезаписать существующие файлы")
    args = parser.parse_args(argv)
    for name, action, path in generate(args.dir, args.force):
        print(f"{action}: {name} ({path})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
