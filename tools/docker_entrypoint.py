#!/usr/bin/env python3
from pathlib import Path
import os


def secret(name: str, env_name: str) -> None:
    path = Path('/run/secrets') / name
    if path.is_file():
        value = path.read_text(encoding='ascii').strip()
        if value:
            os.environ.setdefault(env_name, value)


secret('netpulse_metrics_token', 'NP_METRICS_TOKEN')
secret('netpulse_alertmanager_token', 'NP_ALERTMANAGER_TOKEN')

os.execv('/usr/local/bin/python', ['/usr/local/bin/python', '-X', 'utf8', '-m', 'netpulse', '--port', '8770'])
