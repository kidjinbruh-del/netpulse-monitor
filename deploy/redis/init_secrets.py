#!/usr/bin/env python3
from pathlib import Path
import secrets

PATH = Path(__file__).resolve().parent / 'secrets' / 'redis_password.txt'


def generate():
    PATH.parent.mkdir(parents=True, exist_ok=True)
    if PATH.exists():
        return 'exists'
    PATH.write_text(secrets.token_urlsafe(32), encoding='ascii')
    try:
        PATH.chmod(0o600)
    except OSError:
        pass
    return 'created'


if __name__ == '__main__':
    print(generate())
