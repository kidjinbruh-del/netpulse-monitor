"""Regression tests for bugs found during the audit (batch 1)."""
import json
import os
import re
import sqlite3
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.test_hardening import server
from tests.test_netpulse import _get, _post

ROOT = Path(__file__).resolve().parents[1]


def test_malformed_snmp_response_returns_none():
    """broken BER must not raise NameError from the logging line"""
    from netpulse.infra import parse_snmp_response

    for raw in (b"", b"\xff", b"\x30\x80"):
        assert parse_snmp_response(raw) is None


def test_public_endpoint_error_is_not_leaked(monkeypatch):
    from netpulse.server import Api

    def boom(self, q):
        raise RuntimeError("LEAK_SECRET_123")

    monkeypatch.setattr(Api, "meta", boom)
    with server({"web_auth_enabled": True}) as (_, base):
        code, body = _get(base + "/api/meta")
    assert code == 500
    assert "LEAK_SECRET_123" not in body


def test_post_error_is_not_leaked(monkeypatch):
    from netpulse.server import Api

    def boom(self, q):
        raise RuntimeError("LEAK_SECRET_123")

    monkeypatch.setattr(Api, "journal_add", boom)
    with server() as (_, base):
        code, body = _post(base + "/api/journaladd", {"text": "x"})
    assert code == 500
    assert "LEAK_SECRET_123" not in body


def test_metrics_survives_render_failure(monkeypatch):
    from netpulse import server as server_module

    def boom(svc):
        raise RuntimeError("LEAK_SECRET_123")

    monkeypatch.setattr(server_module, "render_metrics", boom)
    with server() as (_, base):
        code, body = _get(base + "/metrics")
    assert code in (500, 503)
    assert "LEAK_SECRET_123" not in body


def test_security_scan_error_does_not_report_success(monkeypatch):
    from netpulse import server as server_module

    alerts = []

    def fake_submit(fn):
        job_id = 'fake-scan-job'
        server_module.JOBS[job_id] = {
            'status': 'error', 'result': None, 'error': 'boom',
            'started': time.time(), 'finished': time.time()}
        return job_id

    monkeypatch.setattr(server_module, 'submit_job', fake_submit)
    with server() as (httpd, base):
        httpd.svc.push_alert = lambda *a, **k: alerts.append(a[0])
        code, body = _post(base + '/api/securityscan', {})
        assert code == 200, body
        for _ in range(30):
            if alerts:
                break
            time.sleep(0.1)
    assert alerts == ['SECURITY_SCAN_ERROR']


def test_static_prefix_cannot_escape_web_dir():
    from netpulse.server import Handler, WEB_DIR

    class Stub:
        def _send_json(self, payload, code):
            self.result = (payload, code)

        def _send_file(self, full):
            self.result = ("file", full)

        def _static(self, rel):
            raise AssertionError("escape attempt must be rejected before fallback")

    sibling = os.path.join(os.path.dirname(WEB_DIR),
                           os.path.basename(WEB_DIR) + "_evil", "secret.txt")
    rel = os.path.relpath(sibling, WEB_DIR)
    stub = Stub()
    Handler._static(stub, "/" + rel)
    assert stub.result == ({"error": "forbidden"}, 403)


def test_html_svg_symbols_are_defined():
    html = (ROOT / "netpulse" / "web" / "index.html").read_text(encoding="utf-8")
    defined = set(re.findall(r'\bid="(i-[\w-]+)"', html))
    used = set(re.findall(r'<use\b[^>]*href="#(i-[\w-]+)"', html))
    assert used <= defined, f"undefined SVG symbols: {sorted(used - defined)}"


def test_dev_requirements_include_yaml():
    text = (ROOT / "requirements-dev.txt").read_text(encoding="utf-8").lower()
    assert "pyyaml" in text


def test_keepalive_request_state_is_reset():
    import http.client

    cfg = {'web_auth_enabled': True,
           'web_users': [{'name': 'Observer', 'token': 'view-tok', 'role': 'viewer'}]}
    with server(cfg) as (_, base):
        from urllib.parse import urlparse
        parsed = urlparse(base)
        conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=5)
        try:
            conn.request('GET', '/api/whoami', headers={'X-Auth': 'view-tok'})
            first = json.loads(conn.getresponse().read().decode())
            assert first['user'] == 'Observer'
            conn.request('GET', '/api/whoami')
            second = json.loads(conn.getresponse().read().decode())
            assert second['user'] == 'admin', second
        finally:
            conn.close()


def test_public_meta_does_not_leak_secrets():
    cfg = {
        'web_auth_enabled': True,
        'web_token': 'MASTER_TOKEN',
        'web_admins': [{'name': 'admin', 'token': 'ADMIN_TOKEN'}],
        'web_users': [{'name': 'view', 'token': 'VIEWER_TOKEN', 'role': 'viewer'}],
        'email': {'password': 'MAIL_PASSWORD'},
        'proxmox': {'token_secret': 'PVE_SECRET'},
        'infra': {'community': 'SNMP_COMMUNITY'},
        'webhook': {'url': 'https://example/hook?token=HOOK_TOKEN'},
    }
    with server(cfg) as (_, base):
        code, body = _get(base + '/api/meta')
    assert code == 200
    for secret in ('MASTER_TOKEN', 'ADMIN_TOKEN', 'VIEWER_TOKEN', 'MAIL_PASSWORD',
                   'PVE_SECRET', 'SNMP_COMMUNITY', 'HOOK_TOKEN'):
        assert secret not in body


def test_zero_ping_count_does_not_divide_by_zero():
    with server() as (_, base):
        code, body = _get(base + '/api/ping?target=127.0.0.1&count=0')
    assert code == 200, body


def test_cleanup_removes_old_iso_records(tmp_path):
    import sqlite3
    from datetime import datetime, timedelta
    from core.database import DatabaseManager

    db = DatabaseManager(str(tmp_path / 'stats.db'))
    try:
        with sqlite3.connect(db.db_path) as con:
            for table in DatabaseManager.ALLOWED_TABLES:
                con.execute(f'DROP TABLE IF EXISTS {table}')
                con.execute(f'CREATE TABLE {table} (timestamp TEXT)')
            old = (datetime.now() - timedelta(days=30, hours=1)).isoformat()
            fresh = (datetime.now() - timedelta(days=1)).isoformat()
            con.executemany('INSERT INTO traffic (timestamp) VALUES (?)',
                            [(old,), (fresh,)])
            con.commit()
        assert db.cleanup_old_records(30)
        rows = db.execute('SELECT timestamp FROM traffic', fetch=True)
        assert len(rows) == 1 and rows[0]['timestamp'] == fresh
    finally:
        db.close()


def test_direct_trace_does_not_require_running_flag():
    from core.tracer import Tracer

    result = Tracer().trace('127.0.0.1', max_hops=1)
    assert len(result['hops']) == 1


def test_env_overrides_use_full_config_keys(monkeypatch, tmp_path):
    from netpulse.config import _env_overrides

    monkeypatch.setenv('NETPULSE_WEB_PORT', '8771')
    monkeypatch.setenv('NETPULSE_QUOTA_DAILY_MB', '0')
    out = _env_overrides(str(tmp_path / 'config.json'))
    assert out.get('web_port') == 8771
    assert out.get('quota', {}).get('daily_mb') == 0
    assert 'web' not in out or not isinstance(out['web'], dict)


def test_prediction_horizon_changes_result():
    from ai.predictive_agent import PredictiveAgent

    agent = PredictiveAgent()
    for value in [100] * 11 + [110] * 10:
        agent.update({'speed': value})
    short = agent.predict_next('speed', horizon=10)['predicted']
    long = agent.predict_next('speed', horizon=100)['predicted']
    assert long > short


def test_weekly_report_not_lost_when_minute_is_missed():
    from datetime import datetime
    from netpulse.services import MonitorService

    monday_0812 = datetime(2026, 11, 30, 8, 12)
    wr = {'day': 'mon', 'time': '08:00'}
    assert MonitorService._weekly_due(monday_0812, wr, 0)
    assert not MonitorService._weekly_due(monday_0812, wr, monday_0812.timestamp())
    assert not MonitorService._weekly_due(datetime(2026, 11, 30, 11, 0), wr, 0)


def test_journal_import_timestamp_is_timezone_independent():
    from netpulse.cluster_journal import _to_utc

    naive = _to_utc('2026-01-02T03:04:05.000000').isoformat()
    aware = _to_utc('2026-01-02T03:04:05Z').isoformat()
    assert naive == aware == '2026-01-02T03:04:05+00:00'


def test_rate_limit_key_separates_objects():
    from collections import deque
    from netpulse.services import MonitorService

    svc = MonitorService.__new__(MonitorService)
    svc._lock = threading.RLock()
    svc._alert_rl = {}
    svc.live_alerts = deque(maxlen=20)
    svc.db = SimpleNamespace(execute=lambda *a, **k: 1)
    svc.notify_external = lambda *a: None

    svc.push_alert('DUE', 'one', 'planner', rate=100, key='task-a')
    svc.push_alert('DUE', 'two', 'planner', rate=100, key='task-b')
    svc.push_alert('DUE', 'dup', 'planner', rate=100, key='task-a')
    assert len(svc.live_alerts) == 2


def _inventory_db(tmp_path):
    from core.database import DatabaseManager
    from netpulse.inventory import Inventory

    db = DatabaseManager(str(tmp_path / 'inv.db'))
    with sqlite3.connect(db.db_path) as con:
        con.execute('DROP TABLE IF EXISTS hosts')
        con.execute('DROP TABLE IF EXISTS events')
        con.execute('''CREATE TABLE hosts (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL,
            ip TEXT, os TEXT, first_seen TEXT, last_seen TEXT, updated_at TEXT)''')
        con.execute('''CREATE TABLE events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, host_id INTEGER,
            kind TEXT, severity TEXT, source TEXT, text TEXT, dedup_key TEXT)''')
        con.commit()
    svc = SimpleNamespace(db=db, cfg={}, push_alert=lambda *a, **k: None)
    return db, Inventory(svc)


def test_upsert_host_is_atomic_under_threads(tmp_path):
    db, inventory = _inventory_db(tmp_path)
    try:
        barrier = threading.Barrier(8)
        results = []

        def run(i):
            barrier.wait(timeout=5)
            results.append(inventory.upsert_host('PC-1', ip=f'10.0.0.{i}'))

        threads = [threading.Thread(target=run, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        assert len(results) == 8 and len(set(results)) == 1
        assert len(db.execute('SELECT id FROM hosts', fetch=True)) == 1
    finally:
        db.close()


def test_note_event_dedup_is_atomic_under_threads(tmp_path):
    db, inventory = _inventory_db(tmp_path)
    try:
        barrier = threading.Barrier(8)
        results = []

        def run():
            barrier.wait(timeout=5)
            results.append(inventory.note_event(1, 'disk', 'HIGH', 'watchdog',
                                                'test', dedup_key='disk:PC-1'))

        threads = [threading.Thread(target=run) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        assert sum(1 for r in results if r.get('dedup')) >= 7
        assert len(db.execute('SELECT id FROM events', fetch=True)) == 1
    finally:
        db.close()


def test_ids_scan_window_expires(monkeypatch):
    from netpulse.services import ProcessMonitor

    class Svc:
        cfg = {'ids': {'enabled': True, 'window_sec': 1}, 'security': {}}

    monkeypatch.setattr('netpulse.services.psutil.net_connections',
                        lambda kind='inet': [])
    monkeypatch.setattr('netpulse.services.psutil.process_iter',
                        lambda attrs: [])

    pm = ProcessMonitor(Svc())
    pm._scan_window['1.2.3.4'] = {80: time.time() - 10, 443: time.time() - 10}
    pm.sample()
    assert '1.2.3.4' not in pm._scan_window
