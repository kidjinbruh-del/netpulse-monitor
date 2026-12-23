#!/usr/bin/env python3
from pathlib import Path
import secrets

HERE = Path(__file__).resolve().parent
PASSWORD_FILE = HERE / 'secrets' / 'postgres_password.txt'


def generate():
    PASSWORD_FILE.parent.mkdir(parents=True, exist_ok=True)
    if PASSWORD_FILE.exists():
        return 'exists'
    PASSWORD_FILE.write_text(secrets.token_urlsafe(32), encoding='ascii')
    try:
        PASSWORD_FILE.chmod(0o600)
    except OSError:
        pass
    return 'created'


if __name__ == '__main__':
    print(generate())
