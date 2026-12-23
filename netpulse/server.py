"""
HTTP-сервер NetPulse v2 (stdlib).
REST + SSE-стрим живого состояния + Prometheus /metrics + auth-token
+ фоновые задачи (сканы, MTR, LAN) + управление Windows Firewall + автобэкапы.
"""

import ipaddress
import ssl
import hmac
import json
import logging
import logging.handlers
import socket
import time
import uuid
import re
import secrets
import threading
import subprocess
import os
import sys
from pathlib import Path
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import urlopen, Request
from urllib.parse import urlparse, parse_qs, unquote

import psutil

from core import Tracer, SecurityScanner, DatabaseManager
from core.utils import decode_process_output

from . import __version__
from .services import MonitorService
from .metrics import render_metrics
from .l2map import mac_iso
from .health import report as health_report
from . import onboarding
from .cluster_journal import JournalUnavailable
from .api.health import health_routes
import logging

logger = logging.getLogger(__name__)
WORKERS = ThreadPoolExecutor(max_workers=6, thread_name_prefix="np-worker")
JOBS = {}
JOBS_LOCK = threading.RLock()
JOB_SLOTS = threading.BoundedSemaphore(64)

MIME = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
}

SAFE_TARGET = re.compile(r"^[A-Za-z0-9._\-]{1,253}$")
WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")

# Ключи конфига, которые нельзя менять через API (только правкой config.json)
PROTECTED_SETTINGS = {
    "web_auth_enabled", "mikrotik", "metrics", "alertmanager",
    # T4: учётные данные не должны перезаписываться через /api/settings.
    # Ротация master-токена выполняется явно через _regen_token в settings_post.
    "web_token", "web_admins", "web_users",
}

# ---------- защита от брутфорса токена ----------
AUTH_FAILS = {}   # ip -> [count, window_start]
AUTH_BLOCK = {}   # ip -> blocked_until
AUTH_MAX_FAILS = 5
AUTH_BLOCK_SEC = 600
# Публичные эндпоинты: не считаются неудачной авторизацией и не блокируются.
# whoami/meta — SPA проверяет сессию ДО ввода токена; login — сам вход.
PUBLIC_ENDPOINTS = {"whoami", "meta", "login", "refresh", "logout"}
# Чувствительные GET-эндпоинты: только admin/operator, наблюдателю (viewer) — 403.
VIEWER_READ_DENIED = {"settings", "selftest", "backuplist", "audit"}
CLUSTER_SETUP = {
    "NETPULSE_JOURNAL_GATEWAYS": "Один или два HTTPS-адреса Rust-шлюзов через запятую (для локального стенда допустим http://127.0.0.1:…)",
    "NETPULSE_CLUSTER_JOURNAL_TOKEN": "Токен 32–256 ASCII-символов без пробелов, общий с Rust-шлюзами",
    "NETPULSE_CLUSTER_CA": "Необязательный PEM-файл доверенного CA для HTTPS",
}
SESSION_ACCESS_SEC = 30 * 60
SESSION_REFRESH_SEC = 7 * 24 * 3600


def _ip_in_network(ip, network):
    """Проверка вхождения IP в network вида '192.168.1.0/24' или '10.0.0.1'."""
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(network, strict=False)
    except (ValueError, TypeError):
        return False



def _allowlist_denied(ip, cfg):
    """True если IP вне разрешённых сетей (ip_allowlist.enabled=true)."""
    aw = (cfg or {}).get("ip_allowlist") or {}
    if not aw.get("enabled"):
        return False
    nets = aw.get("networks") or []
    for n in nets:
        if _ip_in_network(ip, str(n)):
            return False
    return True


def _auth_db(db):
    """Доступ к БД для блокировок; None, если нет рабочего DatabaseManager."""
    return db if db is not None and not getattr(db, "_closed", False) else None


def _auth_fail(ip, path="", method="", db=None):
    now = time.time()
    store = _auth_db(db)
    if store is not None:
        try:
            with store.connection() as conn:
                row = conn.execute(
                    "SELECT fails, blocked_until FROM auth_blocks WHERE ip=?", (ip,)).fetchone()
                fails, until = (int(row[0] or 0), float(row[1] or 0)) if row else (0, 0.0)
                if until and now < until:
                    return int(until - now)
                if until and now >= until:  # окно истекло — начинаем заново
                    fails = 0
                fails += 1
                blocked_until = now + AUTH_BLOCK_SEC if fails >= AUTH_MAX_FAILS else 0.0
                conn.execute(
                    "INSERT INTO auth_blocks (ip, fails, blocked_until) VALUES (?,?,?) "
                    "ON CONFLICT(ip) DO UPDATE SET "
                    "fails=excluded.fails, blocked_until=excluded.blocked_until",
                    (ip, fails, blocked_until))
                conn.commit()
            logger.warning(f"[AUTH] fail #{fails}/{AUTH_MAX_FAILS} ip={ip} {method} "
                           f"{urlparse(path).path} (persistent)")
            if blocked_until:
                logger.warning(f"[AUTH] BLOCKED ip={ip} for {AUTH_BLOCK_SEC}s (persistent)")
            return bool(blocked_until)
        except Exception as e:
            logger.warning("[AUTH] persistent block storage unavailable, using memory: %s", e)

    # Fallback для юнит-тестов и ситуаций без БД.
    cnt, t0 = AUTH_FAILS.get(ip, [0, now])
    if now - t0 > AUTH_BLOCK_SEC:
        cnt, t0 = 0, now
    cnt += 1
    AUTH_FAILS[ip] = [cnt, t0]
    logger.warning(f"[AUTH] fail #{cnt}/{AUTH_MAX_FAILS} ip={ip} {method} {urlparse(path).path}")
    if cnt >= AUTH_MAX_FAILS:
        AUTH_BLOCK[ip] = now + AUTH_BLOCK_SEC
        AUTH_FAILS.pop(ip, None)
        logger.warning(f"[AUTH] BLOCKED ip={ip} for {AUTH_BLOCK_SEC}s")
        return True
    return False


def _auth_blocked(ip, db=None):
    store = _auth_db(db)
    if store is not None:
        try:
            rows = store.execute(
                "SELECT blocked_until FROM auth_blocks WHERE ip=?", (ip,), fetch=True)
            if rows is None:  # DatabaseManager вернул None при SQL-ошибке
                raise RuntimeError("auth_blocks table unavailable")
            if rows:
                until = float(rows[0].get("blocked_until") or 0)
                if until > time.time():
                    return int(until - time.time())
                store.execute("DELETE FROM auth_blocks WHERE ip=?", (ip,))
            return 0
        except Exception as e:
            logger.warning("[AUTH] persistent block lookup failed, using memory: %s", e)

    until = AUTH_BLOCK.get(ip)
    if until and time.time() < until:
        return int(until - time.time())
    if until:
        AUTH_BLOCK.pop(ip, None)
    return 0


def _auth_clear(ip, db=None):
    """Успешный вход/сброс: удалить и persistent, и memory состояние."""
    store = _auth_db(db)
    if store is not None:
        try:
            store.execute("DELETE FROM auth_blocks WHERE ip=?", (ip,))
        except Exception as e:
            logger.warning("[AUTH] persistent block clear failed: %s", e)
    AUTH_FAILS.pop(ip, None)
    AUTH_BLOCK.pop(ip, None)


def reset_auth_state(db=None):
    """Для тестов: очистить счётчики неудач и блокировки."""
    AUTH_FAILS.clear()
    AUTH_BLOCK.clear()
    store = _auth_db(db)
    if store is not None:
        try:
            store.execute("DELETE FROM auth_blocks")
        except Exception as e:
            logger.warning("[AUTH] persistent auth reset failed: %s", e)


def platform_report_text(svc, days=30):
    """Текстовый отчёт отдела для начальства (журнал + парк + бэкапы)."""
    lines = [
        "=" * 56,
        f"ОТЧЁТ ОТДЕЛА ИТ  ({DatabaseManager.now_utc():%Y-%m-%d %H:%M}, период {days} дн)",
        "=" * 56,
        "",
    ]
    try:
        rep = svc.journal.month_report(days)
        lines += [
            f"Записей в журнале : {rep['entries']}",
            f"Затрачено времени : {rep['minutes']} мин (~{rep['hours']} ч)",
            "",
            "По источникам:",
        ]
        for s in rep["by_source"]:
            lines.append(f"  {s['source']:<10} {s['n']:>4} шт   {s['minutes']:>5} мин")
        if rep["top_users"]:
            lines += ["", "Больше всего времени:"]
            for u in rep["top_users"]:
                lines.append(f"  {u['who']:<20} {u['n']:>3} шт {u['minutes']:>5} мин")
        if rep["top_hosts"]:
            lines += ["", "Топ машин по обращениям:"]
            for h in rep["top_hosts"]:
                lines.append(f"  {h['host']:<20} {h['n']:>3} шт {h['minutes']:>5} мин")
    except AttributeError:
        lines.append("Журнал работ: модуль недоступен")
    except Exception as e:
        lines.append(f"Журнал работ: ошибка ({e})")

    worst = svc.inventory.worst_hosts(5) if hasattr(svc, "inventory") else []
    if worst:
        lines += ["", "Карма парка (худшие):"]
        for w in worst:
            lines.append(f"  {w['name']:<20} карма {w['health_score']}, "
                         f"{'в сети' if w['online'] else 'НЕ В СЕТИ'}")

    try:
        evs = svc.db.execute(
            """SELECT timestamp, severity, COALESCE(h.name,''), text
               FROM events e LEFT JOIN hosts h ON h.id = e.host_id
               WHERE severity IN ('CRITICAL','HIGH')
                 AND datetime(timestamp) > datetime(?)
               ORDER BY e.id DESC LIMIT 15""",
            (DatabaseManager.safe_cutoff(days=days),), fetch=True) or []
        if evs:
            lines += ["", f"Критичные события за {days} дн:"]
            for e in evs:
                lines.append(f"  [{e['timestamp'][:16]}] "
                             f"{e['severity']:<8} {e[2]}: {e['text'][:70]}")
    except Exception:
        pass

    try:
        planner = svc.planner.status_list()
        due = [p for p in planner if p["due"]]
        if due:
            lines += ["", "Просроченные плановые работы:"]
            for p in due:
                lines.append(f"  {p['name']} (каждые {p['every_days']} дн)")
    except Exception:
        pass

    lines += ["", "Сформировано NetPulse", ""]
    return "\n".join(lines)


class JobCapacityError(RuntimeError):
    pass


def submit_job(fn):
    if not JOB_SLOTS.acquire(blocking=False):
        raise JobCapacityError("Очередь занята; повторите запрос позже")
    job_id = uuid.uuid4().hex[:12]
    job = {"status": "running", "result": None, "error": None, "started": time.time()}
    with JOBS_LOCK:
        prune_jobs()
        JOBS[job_id] = job

    def wrap():
        try:
            result = fn()
            with JOBS_LOCK:
                job.update(result=result, status="done", finished=time.time())
        except Exception as error:
            with JOBS_LOCK:
                job.update(status="error", error=str(error), finished=time.time())
        finally:
            JOB_SLOTS.release()
    try:
        WORKERS.submit(wrap)
    except Exception:
        with JOBS_LOCK:
            JOBS.pop(job_id, None)
        JOB_SLOTS.release()
        raise
    return job_id


def prune_jobs(max_age=1800):
    cutoff = time.time() - max_age
    with JOBS_LOCK:
        for jid, job in list(JOBS.items()):
            if job["status"] != "running" and job.get("finished", job["started"]) < cutoff:
                del JOBS[jid]
        completed = sorted(((jid, job) for jid, job in JOBS.items() if job['status'] != 'running'),
                           key=lambda item: item[1].get('finished', item[1]['started']))
        for jid, _ in completed[:max(0, len(JOBS) - 1024)]:
            JOBS.pop(jid, None)


def redact_audit(value):
    if isinstance(value, dict):
        return {key: ('***' if any(word in key.lower() for word in
                ('token', 'password', 'secret', 'community', 'api_key')) else redact_audit(item))
                for key, item in value.items()}
    if isinstance(value, list):
        return [redact_audit(item) for item in value]
    return value


def discard_masked(value):
    if isinstance(value, dict):
        return {key: discard_masked(item) for key, item in value.items() if item != '***'}
    if isinstance(value, list):
        return [discard_masked(item) for item in value]
    return value


def _build_cookie(cfg, token, max_age, secure_override=None):
    """Построить строку Set-Cookie для сессионной куки.

    Флаги берутся из cfg['web_session']; secure по умолчанию False для
    локальной разработки, True — только за TLS/TLS-terminating reverse proxy.
    secure_override позволяет форсировать значение (используется при logout,
    когда куку нужно удалить независимо от схемы соединения).
    """
    ws = (cfg or {}).get("web_session", {})
    name = str(ws.get("cookie_name", "np_session"))
    samesite = str(ws.get("cookie_samesite", "Lax"))
    httponly = bool(ws.get("cookie_http_only", True))
    path = str(ws.get("cookie_path", "/"))
    secure = bool(ws.get("cookie_secure", False))
    if secure_override is not None:
        secure = secure_override
    parts = [
        f"{name}={token}",
        f"Path={path}",
        f"Max-Age={max_age}",
    ]
    if httponly:
        parts.append("HttpOnly")
    if samesite:
        parts.append(f"SameSite={samesite}")
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


# ================= Firewall (NetLimiter/Portmaster идея) =================

class FirewallCtl:
    RULE_PREFIX = "NetPulse_"

    @staticmethod
    def admin_ok():
        """Проверка прав администратора (нужны для изменения правил firewall)"""
        if sys.platform != "win32":
            return False
        try:
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False

    @staticmethod
    def _run(args):
        flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        r = subprocess.run(["netsh", "advfirewall", "firewall"] + args,
                           capture_output=True, timeout=10, creationflags=flags)
        out = decode_process_output(r.stdout + r.stderr)
        ok = r.returncode == 0 and ("Ok." in out or "ОК" in out or "обновлено" in out.lower()
                                    or "Updated" in out or "added" in out.lower()
                                    or "удалено" in out.lower() or "deleted" in out.lower())
        return ok, out.strip()[:200]

    @classmethod
    def block_ip(cls, ip, direction="both"):
        name = f"{cls.RULE_PREFIX}IP_{ip.replace(':', '_')}"
        results = []
        dirs = ["in", "out"] if direction == "both" else [direction]
        for d in dirs:
            ok, msg = cls._run(["add", "rule", f"name={name}_{d}",
                                f"dir={d}", "action=block", f"remoteip={ip}"])
            results.append({"dir": d, "ok": ok})
        return {"ok": all(x["ok"] for x in results), "results": results}

    @classmethod
    def block_app(cls, path):
        if not os.path.exists(path):
            return {"ok": False, "error": "файл не найден"}
        name = f"{cls.RULE_PREFIX}APP_{uuid.uuid4().hex[:6]}"
        results = []
        for d in ("in", "out"):
            ok, _ = cls._run(["add", "rule", f"name={name}_{d}",
                              f"dir={d}", "action=block",
                              f"program={path}", "enable=yes"])
            results.append(ok)
        return {"ok": all(results), "name": name}

    @classmethod
    def unblock(cls, rule_name):
        ok, msg = cls._run(["delete", "rule", f"name={rule_name}"])
        return {"ok": ok}

    @classmethod
    def list_rules(cls):
        flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        try:
            r = subprocess.run(["netsh", "advfirewall", "firewall", "show",
                                "rule", "name=all", "dir=out"],
                               capture_output=True, timeout=15, creationflags=flags)
            text = decode_process_output(r.stdout)
            rules = []
            current = {}
            for line in text.splitlines():
                line = line.strip()
                m = re.match(r"^Имя правила:\s+(.+)$|^Rule Name:\s+(.+)$", line)
                if m:
                    name = m.group(1) or m.group(2)
                    if current.get("name", "").startswith(cls.RULE_PREFIX):
                        rules.append(current)
                    current = {"name": name}
                elif current is not None:
                    m2 = re.match(r"^(?:Включено|Enabled):\s+(\S+)", line)
                    if m2:
                        current["enabled"] = m2.group(1)
                    m3 = re.match(r"^(?:Удаленный IP-адрес|RemoteIP):\s+(\S+)", line)
                    if m3:
                        current["remoteip"] = m3.group(1)
                    m4 = re.match(r"^(?:Программа|Program):\s+(.+)$", line)
                    if m4:
                        current["program"] = m4.group(1).strip()
            if current.get("name", "").startswith(cls.RULE_PREFIX):
                rules.append(current)
            return {"rules": rules}
        except Exception as e:
            return {"rules": [], "error": str(e)}


# ================= Автобэкап =================

class BackupManager:
    def __init__(self, config):
        self.cfg = config
        self.data_dir = Path.cwd()
        self._stop = threading.Event()

    def start(self):
        threading.Thread(target=self._loop, daemon=True, name="np-backup").start()

    def stop(self):
        self._stop.set()

    def _loop(self):
        while not self._stop.is_set():
            self.run_backup_if_due()
            self._stop.wait(600)

    def run_backup_if_due(self):
        bc = self.cfg.get("backup", {})
        if not (bc.get("enabled") and bc.get("time")):
            return
        now = DatabaseManager.now_utc().strftime("%H:%M")
        stamp_file = os.path.join(bc.get("dir", "C:\\Backups"), ".last_auto_run")
        target_time = bc["time"]
        today_stamp = DatabaseManager.now_utc().strftime("%Y%m%d")
        try:
            if now >= target_time and (not os.path.exists(stamp_file)
                                       or open(stamp_file).read().strip() != today_stamp):
                result = self.run_backup_now()
                if not result.get("ok"):
                    return
                os.makedirs(os.path.dirname(stamp_file), exist_ok=True)
                with open(stamp_file, "w") as f:
                    f.write(today_stamp)
                self.rotate(int(bc.get("keep", 7)))
        except Exception as e:
            logger.info(f"[backup] {e}")

    def _backup_dir(self):
        destination = Path(self.cfg.get("backup", {}).get("dir", "C:\\Backups"))
        return destination if destination.is_absolute() else self.data_dir / destination

    def run_backup_now(self, rar=None):
        """Consistent data bundle. The legacy rar argument is ignored."""
        from .recovery import create, RecoveryError
        try:
            return create(self.data_dir, self._backup_dir())
        except (OSError, RecoveryError, sqlite3.Error):
            logger.exception("Data backup failed")
            return {"ok": False, "error": "Не удалось создать снимок: проверьте каталог данных, свободное место и права"}

    def rotate(self, keep=7):
        dest_dir = self._backup_dir()
        try:
            keep = max(1, min(100, int(keep)))
            archives = sorted((p for p in dest_dir.iterdir()
                               if p.is_file() and not p.is_symlink()
                               and p.name.startswith("netpulse_auto_")
                               and p.suffix in (".zip", ".rar")),
                              key=lambda p: p.stat().st_mtime_ns, reverse=True)
            for old in archives[keep:]:
                old.unlink()
        except (OSError, ValueError, TypeError):
            logger.warning("Backup retention could not be completed")


# ================= API =================

class Api:
    def __init__(self, service: MonitorService, config, backup: BackupManager):
        self._request_state = threading.local()
        self.svc = service
        self.cfg = config
        self.backup = backup
        self.tracer = Tracer()

    @property
    def _cached_body(self):
        return getattr(self._request_state, 'body', None)

    @_cached_body.setter
    def _cached_body(self, value):
        self._request_state.body = value

    @property
    def _cached_actor(self):
        return getattr(self._request_state, 'actor', None)

    @_cached_actor.setter
    def _cached_actor(self, value):
        self._request_state.actor = value

    @property
    def _cached_role(self):
        return getattr(self._request_state, 'role', None)

    @_cached_role.setter
    def _cached_role(self, value):
        self._request_state.role = value

    def cluster_status(self, q):
        gateway = getattr(getattr(self.svc, "journal", None), "gateway", None)
        if gateway is None:
            return {
                "ok": True,
                "configured": False,
                "state": "unconfigured",
                "message": "Кластер не настроен для этого экземпляра NetPulse.",
                "setup": CLUSTER_SETUP,
            }
        origins = [str(origin) for origin in (getattr(gateway, "origins", None) or [])]
        base = {
            "configured": True,
            "gateways": origins,
            "gateway_count": len(origins),
            "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        started = time.monotonic()

        def failure(status, state, message):
            return (status, {
                **base,
                "ok": False,
                "state": state,
                "quorum": False,
                "leader": None,
                "telemetry": None,
                "nodes": [],
                "latency_ms": int(round((time.monotonic() - started) * 1000)),
                "error": message,
            })

        try:
            payload = gateway.request("/status")
        except JournalUnavailable as error:
            message = str(error) or "Нет ответа от шлюза кластера"
            if getattr(error, "status", 503) in (401, 403):
                message += " Проверьте NETPULSE_CLUSTER_JOURNAL_TOKEN."
            logger.warning("[cluster] статус недоступен: %s", message)
            return failure(503, "unavailable", message)
        except Exception:
            logger.exception("[cluster] ошибка запроса статуса")
            return failure(502, "error", "Не удалось получить состояние кластера")
        if not isinstance(payload, dict) or "quorum" not in payload:
            logger.warning("[cluster] шлюз вернул неожиданный статус")
            return failure(502, "error", "Шлюз вернул некорректный ответ о состоянии кластера")
        quorum = bool(payload.get("quorum"))
        nodes = [node for node in (payload.get("nodes") or [])
                 if isinstance(node, dict)] if isinstance(payload.get("nodes"), list) else []
        telemetry = payload.get("telemetry")
        if telemetry not in ("primary", "standby"):
            telemetry = None
        leader = payload.get("leader")
        if not isinstance(leader, str) or not leader:
            leader = None
        result = {
            **base,
            "ok": bool(payload.get("ok", quorum)) and quorum,
            "state": "healthy" if quorum else "degraded",
            "quorum": quorum,
            "leader": leader,
            "telemetry": telemetry,
            "nodes": nodes,
            "latency_ms": int(round((time.monotonic() - started) * 1000)),
        }
        if payload.get("error"):
            result["error"] = str(payload["error"])[:300]
        return result

    # ----- состояние -----

    def state(self, q):
        snap = self.svc.get_snapshot()
        snap["forecast"] = self.svc.forecast_speed()
        snap["quota"] = self.svc.quota.usage()
        return snap

    def stream(self, q, handler):
        """SSE: живой поток состояния раз в секунду"""
        handler.send_response(200)
        handler.send_header("Content-Type", "text/event-stream; charset=utf-8")
        handler.send_header("Cache-Control", "no-store")
        handler.send_header("Connection", "keep-alive")
        handler.end_headers()

        idle_deadline = time.time() + 3600
        try:
            while not handler.close_connection and time.time() < idle_deadline:
                data = self.svc.state_json_cached()
                chunk = f"data: {data}\n\n".encode("utf-8")
                handler.wfile.write(b"data: ping\n\n")
                handler.wfile.write(chunk)
                handler.wfile.flush()
                time.sleep(1)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def history(self, q):
        minutes = int(q.get("minutes", ["30"])[0])
        seconds = min(max(minutes * 60, 60), 1800)
        rows = self.svc.get_history(seconds)
        return {"points": [
            {"t": t, "down_kbps": round(d, 1), "up_kbps": round(u, 1), "ping_ms": p}
            for t, d, u, p in rows]}

    def db_history(self, q):
        hours = min(max(int(q.get("hours", ["24"])[0]), 1), 168)
        return {"hours": hours, "buckets": self.svc.db_history(hours)}

    def interfaces(self, q):
        return self.svc.interfaces_info()

    def connections(self, q):
        try:
            include_listen = q.get("listening", ["0"])[0] in ("1", "true", "True")
            limit = min(int(q.get("limit", ["150"])[0]), 500)
        except (ValueError, IndexError, TypeError):
            include_listen = False
            limit = 150
        conns = self.svc.connections(limit=limit + 50,
                                     include_listening=include_listen)
        if isinstance(conns, dict):
            return conns
        est = [c for c in conns if c["status"] != "LISTEN"]
        data = (conns if include_listen else est)[:limit]
        return {"count": len(data), "connections": data}

    def top_processes(self, q):
        return {"processes": self.svc.top_processes_by_conns()}

    # ----- приложения (GlassWire/NetLimiter идея) -----

    def apps(self, q):
        procs = self.svc.procmon.top_io(40)
        return {"apps": procs, "admin": self.svc.snapshot["mode"]["admin"]}

    def app_new_connections(self, q):
        return {"events": self.svc.procmon.new_connections(80)}

    def firewall_block_ip(self, q):
        body = self._read_body()
        ip = str(body.get("ip", "")).strip()
        if not re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", ip):
            return (400, {"error": "нужен IPv4"})
        res = FirewallCtl.block_ip(ip)
        if res.get("ok"):
            self.svc.push_alert("FIREWALL_BLOCK", f"IP {ip} заблокирован в Windows Firewall",
                                "firewall")
        return res

    def app_exe(self, q):
        """Путь к исполняемому файлу процесса (для блокировки приложения)"""
        try:
            pid = int(q.get("pid", ["0"])[0])
            exe = psutil.Process(pid).exe()
            return {"pid": pid, "exe": exe or ""}
        except Exception:
            return {"pid": 0, "exe": "", "error": "процесс недоступен"}

    def firewall_block_app(self, q):
        body = self._read_body()
        pid = int(body.get("pid") or 0)
        path = str(body.get("path", "")).strip()
        if not path and pid:
            try:
                path = psutil.Process(pid).exe() or ""
            except Exception:
                path = ""
        if not path or not os.path.exists(path):
            return (400, {"error": "путь к exe не найден (запустите от админа или укажите вручную)"})
        res = FirewallCtl.block_app(path)
        if res.get("ok"):
            self.svc.push_alert("FIREWALL_BLOCK_APP",
                                f"Приложение заблокировано: {path}", "firewall")
        res["path"] = path
        return res

    def firewall_rules(self, q):
        return FirewallCtl.list_rules()

    def firewall_unblock(self, q):
        body = self._read_body()
        name = str(body.get("name", ""))
        if not name.startswith(FirewallCtl.RULE_PREFIX):
            return (400, {"error": "можно удалять только правила NetPulse"})
        return FirewallCtl.unblock(name)

    # ----- IDS -----

    def ids_feed(self, q):
        return {"events": self.svc.procmon.ids_feed(80)}

    # ----- диагностика -----

    def ping_probe(self, q):
        target = (q.get("target", [""])[0] or "").strip()
        if not SAFE_TARGET.match(target):
            return (400, {"error": "некорректный адрес"})
        count = max(1, min(int(q.get("count", ["5"])[0]), 10))
        from core.utils import parse_ping_output
        import subprocess as sp
        results = []
        for i in range(count):
            cmd = (["ping", "-n", "1", "-w", "2000", target] if sys.platform == "win32"
                   else ["ping", "-c", "1", "-W", "2", target])
            try:
                proc = sp.run(cmd, capture_output=True, timeout=4,
                              creationflags=subprocess.CREATE_NO_WINDOW
                              if sys.platform == "win32" else 0)
                out = decode_process_output(proc.stdout + proc.stderr)
                ms, loss = parse_ping_output(out)
                results.append({"ok": not loss, "ms": ms})
            except Exception:
                results.append({"ok": False, "ms": None})
        oks = [r["ms"] for r in results if r["ok"]]
        return {
            "target": target, "results": results,
            "avg_ms": round(sum(oks) / len(oks), 1) if oks else None,
            "loss_pct": round(100 * (count - len(oks)) / count, 1),
        }

    def trace(self, q):
        target = (q.get("target", [""])[0] or "").strip()
        max_hops = min(int(q.get("max", ["14"])[0]), 20)
        if not SAFE_TARGET.match(target):
            return (400, {"error": "некорректный адрес"})
        result = self.tracer.trace(target, max_hops=max_hops)
        self.svc.db.execute(
            """INSERT INTO traces (timestamp, target, hops, avg_ms, tz_naive)
               VALUES (?,?,?,?,0)""",
            (DatabaseManager.now_utc().isoformat(), target, result.get("total_hops", 0),
             result.get("avg_ms", 999)))
        return result

    def trace_targets(self, q):
        targets = self.cfg.get("diagnostics", {}).get("trace_targets", [])
        jobs = {t: submit_job(lambda tt=t: self.tracer.trace(tt)) for t in targets}
        results = {}
        for t, jid in jobs.items():
            deadline = time.time() + 120
            while time.time() < deadline:
                j = JOBS.get(jid, {})
                if j.get("status") != "running":
                    results[t] = j.get("result") if j.get("status") == "done" \
                        else {"error": j.get("error")}
                    break
                time.sleep(1)
            else:
                results[t] = {"error": "timeout"}
        return results

    def dns_best(self, q):
        return self.tracer.find_best_dns()

    def dns_resolve(self, q):
        import socket
        hosts = set(q.get("hosts", self.cfg.get("diagnostics", {})
                          .get("resolve_hosts", [])))
        out = []
        for host in sorted(str(h) for h in hosts)[:12]:
            try:
                t0 = time.perf_counter()
                infos = socket.getaddrinfo(host, 443, socket.AF_INET)
                ms = (time.perf_counter() - t0) * 1000
                ip = infos[0][4][0] if infos else "?"
                out.append({"host": host, "ip": ip, "ms": round(ms, 1)})
            except Exception:
                out.append({"host": host, "ip": None, "ms": None})
        return {"results": out}

    def speedtest(self, q):
        st = self.cfg.get("speedtest", {})
        nbytes = min(int(q.get("bytes", [st.get("bytes", 8000000)])[0]), 64_000_000)
        timeout = int(st.get("timeout_sec", 20))
        t0 = time.perf_counter()
        received = 0
        url = st.get("url_down", "").format(bytes=nbytes)
        req = Request(url, headers={"User-Agent":
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) NetPulse/" + __version__})
        with urlopen(req, timeout=timeout) as resp:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                received += len(chunk)
                if time.perf_counter() - t0 > timeout:
                    break
        elapsed = max(time.perf_counter() - t0, 1e-6)
        mbps = received * 8 / elapsed / 1e6
        self.svc.db.execute(
            """INSERT INTO speedtest_log (timestamp, mbps, direction, bytes)
               VALUES (?,?,?,?)""",
            (DatabaseManager.now_utc().isoformat(), round(mbps, 2), "down", received))
        return {"bytes": received, "seconds": round(elapsed, 2), "mbps": round(mbps, 2)}

    def speedtest_upload(self, q):
        st = self.cfg.get("speedtest", {})
        nbytes = min(int(q.get("bytes", [2000000])[0]), 16_000_000)
        url = st.get("url_up", "")
        payload = b"x" * 65536
        t0 = time.perf_counter()
        sent = 0
        try:
            while sent < nbytes and time.perf_counter() - t0 < st.get("timeout_sec", 20):
                req = Request(url, data=payload, method="POST",
                              headers={"User-Agent":
                                  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) NetPulse/"
                                  + __version__})
                urlopen(req, timeout=10).read(64)
                sent += len(payload)
        except Exception:
            pass
        elapsed = max(time.perf_counter() - t0, 1e-6)
        mbps = sent * 8 / elapsed / 1e6
        self.svc.db.execute(
            """INSERT INTO speedtest_log (timestamp, mbps, direction, bytes)
               VALUES (?,?,?,?)""",
            (DatabaseManager.now_utc().isoformat(), round(mbps, 2), "up", sent))
        return {"bytes": sent, "seconds": round(elapsed, 2),
                "mbps": round(mbps, 2), "note": "оценочно при успешных ответах"}

    def speedtest_log(self, q):
        rows = self.svc.db.execute(
            """SELECT timestamp, mbps, direction FROM speedtest_log
               ORDER BY id DESC LIMIT 30""", fetch=True) or []
        return {"log": rows}

    # ----- MTR -----

    def mtr_start(self, q):
        body = self._read_body()
        self.svc.mtr.start(target=body.get("target"),
                           max_hops=body.get("max_hops"),
                           cycle_sec=body.get("cycle_sec"))
        return {"ok": True}

    def mtr_stop(self, q):
        self.svc.mtr.stop()
        return {"ok": True}

    def mtr_stats(self, q):
        return self.svc.mtr.stats()

    # ----- LAN -----

    def lan_scan_job(self, q):
        from .lan_discovery import select
        selected = select(self._read_body().get('interface'))
        if selected['hosts'] > 1024:
            raise ValueError('Подсеть содержит больше 1024 адресов')
        return {'job': submit_job(lambda: self.svc.lan.scan(interface=selected['id'])), 'network': selected}

    def lan_scan(self, q):
        job_id = submit_job(lambda: self.svc.lan.scan())
        deadline = time.time() + 90
        while time.time() < deadline:
            j = JOBS.get(job_id, {})
            if j.get("status") != "running":
                return {"devices": j.get("result") or [],
                        "error": j.get("error")} if j.get("status") == "done" \
                    else {"error": j.get("error")}
            time.sleep(1.5)
        return (504, {"error": "скан превысил таймаут"})

    def lan_devices(self, q):
        from .lan_discovery import interfaces
        available = interfaces()
        identifier = q.get('interface', [''])[0]
        selected = next((item for item in available if item['id'] == identifier), None)
        selected = selected or (available[0] if available else {})
        devices = self.svc.lan.devices_from_db()
        if selected.get('subnet'):
            network = ipaddress.ip_network(selected['subnet'])
            devices = [item for item in devices if item.get('ip') and
                       _ip_in_network(item['ip'], str(network))]
        return {'devices': devices, 'interfaces': available,
                'subnet': selected.get('subnet', ''), 'self_ip': selected.get('ip', ''),
                'selected_interface': selected.get('id', ''), 'self_name': socket.gethostname(),
                'scanning': self.svc.lan.scanning, 'last_result': self.svc.lan.last_result,
                'last_network': getattr(self.svc.lan, 'last_network', None),
                'warning': getattr(self.svc.lan, 'last_error', '')}

    def lan_alias(self, q):
        body = self._read_body()
        mac = str(body.get("mac") or "").strip()
        alias = str(body.get("alias") or "").strip()[:80]
        if not re.match(r"^[0-9A-Fa-f:\.\-]{12,17}$", mac):
            return (400, {"error": "некорректный MAC"})
        n = self.svc.db.execute(
            "UPDATE lan_devices SET alias = ? WHERE mac = ?", (alias, mac))
        return {"ok": bool(n), "mac": mac, "alias": alias}

    def port_scan(self, q):
        body = self._read_body()
        host = str(body.get("host", "")).strip()
        ports = body.get("ports")
        if not SAFE_TARGET.match(host):
            return (400, {"error": "некорректный хост"})
        if isinstance(ports, list) and ports:
            try:
                ports = [int(p) for p in ports][:100]
            except Exception:
                ports = None
        from .services import PortScanner
        job_id = submit_job(lambda: PortScanner.tcp_scan(host, ports))
        deadline = time.time() + 60
        while time.time() < deadline:
            j = JOBS.get(job_id, {})
            if j.get("status") != "running":
                return j.get("result") if j.get("status") == "done" \
                    else {"error": j.get("error")}
            time.sleep(1)
        return (504, {"error": "таймаут сканирования"})

    # ----- безопасность -----
    def security_scan(self, q):
        body = self._read_body()
        quick = bool(body.get("quick"))
        ports = self.cfg.get("security", {}).get("suspicious_ports", [])
        if quick:
            fn = lambda: {
                "Подозрительные соединения":
                    SecurityScanner.detect_suspicious_connections(ports),
                "HOSTS файл": SecurityScanner.check_hosts_file(),
            }
        else:
            def full():
                res = SecurityScanner.run_full_scan(ports)
                wl = (self.cfg.get("ids") or {}).get("whitelist") or []
                hidden = res.get("Скрытые процессы") or []
                res["Скрытые процессы"] = [
                    h for h in hidden
                    if not self.svc.infra.whitelist_match_hidden(
                        h.get("path") or "")]
                return res
            fn = full

        job_id = submit_job(fn)

        def finalize():
            deadline = time.time() + 300
            while time.time() < deadline:
                j = JOBS.get(job_id, {})
                status = j.get("status")
                if status != "running":
                    if status == "done":
                        res = j.get("result") or {}
                        total = sum(len(v) for v in res.values()) if isinstance(res, dict) else 0
                        self.svc.push_alert(
                            "SECURITY_SCAN",
                            f"Скан завершён: угроз {total} ({'быстрый' if quick else 'полный'})",
                            "scanner")
                    else:
                        self.svc.push_alert(
                            "SECURITY_SCAN_ERROR",
                            f"Скан не завершён: {j.get('error') or status}", "scanner")
                    return
                time.sleep(1)
            self.svc.push_alert("SECURITY_SCAN_ERROR",
                                "Скан не завершился за 300 с", "scanner")

        WORKERS.submit(finalize)
        return {"job": job_id}

    def security_result(self, q):
        job_id = q.get("job", [""])[0]
        j = JOBS.get(job_id)
        if not j:
            return (404, {"error": "задача не найдена"})
        return {"status": j["status"], "result": j["result"], "error": j["error"]}

    # ----- захват пакетов -----

    def capture_start(self, q):
        body = self._read_body()
        return self.svc.capture.start(filter_proto=body.get("proto"))

    def capture_stop(self, q):
        self.svc.capture.stop()
        return {"ok": True}

    def capture_state(self, q):
        return self.svc.capture.snapshot(120)

    # ----- алерты -----

    def alerts(self, q):
        limit = max(1, min(int(q.get("limit", ["80"])[0]), 300))
        rows = self.svc.db.execute(
            """SELECT id, timestamp, alert_type, message, source, acknowledged
               FROM alerts ORDER BY id DESC LIMIT ?""",
            (limit,), fetch=True) or []
        unread = self.svc.db.execute(
            "SELECT COUNT(*) AS n FROM alerts WHERE acknowledged = 0", fetch=True)
        return {"alerts": rows,
                "unread": (unread[0]["n"] if unread else 0) or 0,
                "live": list(self.svc.live_alerts)[:20]}

    def alerts_ack(self, q):
        body = self._read_body()
        alert_id = body.get("id")
        if alert_id:
            self.svc.db.execute(
                "UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,))
        else:
            self.svc.db.execute(
                "UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0")
        return {"ok": True}

    # ----- AI -----

    def ai_stats(self, q):
        stats = self.svc.ai.get_stats()
        pred = self.svc.ai.predictive_agent.predict_next("speed")
        anomalies = self.svc.ai.get_anomalies(15)
        cfg_ai = self.cfg.get("ai", {})
        return {
            "enabled": cfg_ai.get("enabled", True),
            "threshold": cfg_ai.get("anomaly_threshold", 0.6),
            "stats": stats.get("traffic", {}),
            "forecast": self.svc.forecast_speed(),
            "prediction": {k: v for k, v in pred.items() if k != "timestamp"}
            if "error" not in pred else None,
            "anomalies": list(reversed(anomalies)),
        }

    def ai_train(self, q):
        data = self.svc._training_provider()
        ok = self.svc.ai.train_model(data) if data and len(data) >= 10 else False
        return {"ok": ok, "samples": len(data or [])}

    # ----- настройки / бэкапы -----

    def settings_get(self, q):
        from .api.settings import settings_routes
        return settings_routes["settings_get"](self, q)

    def settings_get_legacy(self, q):
        cfg = redact_audit(json.loads(json.dumps(self.cfg)))
        if (cfg.get('webhook') or {}).get('url'):
            cfg['webhook']['url'] = '***'
        cfg['web_token_masked'] = '***' if self.cfg.get('web_token') else ''
        return cfg

    def settings_post(self, q):
        from .api.settings import settings_routes
        return settings_routes["settings_post"](self, q)

    def settings_post_legacy(self, q):
        body = self._read_body()
        regen = body.pop("_regen_token", False)
        for key in PROTECTED_SETTINGS:
            body.pop(key, None)
        rotated_token = uuid.uuid4().hex if regen else None
        if rotated_token:
            body["web_token"] = rotated_token
        # Masked user lists are display-only: never overwrite stored credentials.
        if "***" in json.dumps(body.get("web_users", [])):
            body.pop("web_users", None)
        body = discard_masked(body)
        self.svc.apply_settings(body)
        result = {"ok": True, "config": self.settings_get(q)}
        if rotated_token:
            result["new_token"] = rotated_token
        return result

    def refresh(self, q):
        from .api.auth import auth_routes
        return auth_routes["refresh"](self, q)

    def refresh_legacy(self, q):
        """T2: обмен refresh-токена на новый access-токен."""
        if not (self.cfg.get('auth') or {}).get('sessions_enabled'):
            return (403, {"ok": False, "error": "sessions disabled"})
        body = self._read_body()
        refresh = str(body.get("refresh_token") or "").strip()
        if not refresh:
            return (400, {"ok": False, "error": "missing refresh_token"})
        db = getattr(self.svc, "db", None)
        rows = (db.execute(
            "SELECT user, role, refresh_expires_at FROM auth_sessions "
            "WHERE refresh_token=?", (refresh,), fetch=True) or []) if db is not None else []
        now = time.time()
        if not rows or float(rows[0]["refresh_expires_at"]) <= now:
            return (401, {"ok": False, "error": "invalid or expired refresh token"})
        access = secrets.token_urlsafe(32)
        next_refresh = secrets.token_urlsafe(32)
        next_csrf = secrets.token_urlsafe(32)
        expires = now + SESSION_ACCESS_SEC
        refresh_expires = now + SESSION_REFRESH_SEC
        db.execute(
            "UPDATE auth_sessions SET token=?, refresh_token=?, refresh_expires_at=?, "
            "expires_at=?, csrf_token=? WHERE refresh_token=?",
            (access, next_refresh, refresh_expires, expires, next_csrf, refresh))
        return {"ok": True, "access_token": access,
                "refresh_token": next_refresh, "csrf_token": next_csrf,
                "expires_at": expires,
                "user": rows[0]["user"], "role": rows[0]["role"]}

    def logout(self, q):
        from .api.auth import auth_routes
        return auth_routes["logout"](self, q)

    def logout_legacy(self, q):
        """T2: отзыв сессии по access и/или refresh токену."""
        body = self._read_body()
        access = str(body.get("access_token") or "").strip()
        refresh = str(body.get("refresh_token") or "").strip()
        db = getattr(self.svc, "db", None)
        if db is not None:
            if access:
                db.execute("DELETE FROM auth_sessions WHERE token=?", (access,))
            if refresh:
                db.execute("DELETE FROM auth_sessions WHERE refresh_token=?", (refresh,))
            db.execute("DELETE FROM auth_sessions WHERE expires_at < ? AND refresh_expires_at < ?",
                       (time.time(), time.time()))
        return {"ok": True}

    def sessions_get(self, q):
        from .api.auth import auth_routes
        return auth_routes["sessions"](self, q)

    def sessions_get_legacy(self, q):
        """Список активных сессий текущего пользователя без секретов."""
        db = getattr(self.svc, "db", None)
        if db is None:
            return {"sessions": []}
        now = time.time()
        db.execute("DELETE FROM auth_sessions WHERE refresh_expires_at < ?", (now,))
        actor = getattr(self, "_cached_actor", None)
        if not actor:
            return {"sessions": []}
        rows = db.execute(
            "SELECT created_at, expires_at, refresh_expires_at, ip, role FROM auth_sessions "
            "WHERE user=? ORDER BY created_at DESC", (actor,), fetch=True) or []
        return {"sessions": [
            {"created_at": r["created_at"], "expires_at": r["expires_at"],
             "refresh_expires_at": r["refresh_expires_at"], "ip": r["ip"], "role": r["role"]}
            for r in rows
        ]}

    def sessions_revoke(self, q):
        from .api.auth import auth_routes
        return auth_routes["sessionsrevoke"](self, q)

    def sessions_revoke_legacy(self, q):
        """Отозвать все сессии текущего пользователя."""
        db = getattr(self.svc, "db", None)
        actor = getattr(self, "_cached_actor", None)
        if db is None or not actor:
            return {"ok": False}
        db.execute("DELETE FROM auth_sessions WHERE user=?", (actor,))
        return {"ok": True}

    def backup_run(self, q):
        from .api.backup import backup_routes
        return backup_routes["run"](self, q)

    def backup_run_legacy(self, q):
        res = self.backup.run_backup_now()
        if res.get("ok"):
            self.backup.rotate(int(self.cfg.get("backup", {}).get("keep", 7)))
        return res

    def backup_job(self, q):
        from .api.backup import backup_routes
        return backup_routes["job"](self, q)

    def backup_job_legacy(self, q):
        return {'job': submit_job(lambda: self.backup_run_legacy({}))}

    def backup_verify(self, q):
        from .api.backup import backup_routes
        return backup_routes["verify"](self, q)

    def backup_verify_legacy(self, q):
        from .recovery import inspect
        name = self._read_body().get('name', '')
        if not isinstance(name, str) or not name or Path(name).name != name or not name.endswith('.zip'):
            raise ValueError('Выберите ZIP-архив из списка резервных копий')
        root = Path(self.cfg.get('backup', {}).get('dir', 'C:\\Backups')).resolve()
        archive = (root / name).resolve()
        if archive.parent != root or not archive.is_file():
            raise ValueError('Архив не найден в каталоге резервных копий')
        return {'job': submit_job(lambda: inspect(archive))}

    def backup_list(self, q):
        from .api.backup import backup_routes
        return backup_routes["list"](self, q)

    def backup_list_legacy(self, q):
        d = self.cfg.get("backup", {}).get("dir", "C:\\Backups")
        try:
            files = sorted((f for f in os.listdir(d)
                            if f.endswith((".rar", ".zip"))), reverse=True)[:20]
            out = [{"name": f,
                    "size_mb": round(os.path.getsize(os.path.join(d, f)) / 1048576, 1)}
                   for f in files]
            return {"backups": out, "dir": d}
        except Exception as e:
            return {"backups": [], "error": str(e)}

    # ----- отчёты -----

    def report_data(self, q):
        snap = self.svc.get_snapshot()
        try:
            agg = self.svc.db.execute(
                """SELECT COUNT(*) AS samples, AVG(speed) AS avg_kbps, MAX(speed) AS max_kbps
                   FROM traffic WHERE ((tz_naive = 0 AND timestamp > strftime('%Y-%m-%dT%H:%M:%S','now', '-24 hours')) OR (tz_naive = 1 AND timestamp > strftime('%Y-%m-%dT%H:%M:%S','now','localtime', '-24 hours')))""",
                fetch=True) or [{}]
        except Exception:
            agg = [{}]
        try:
            ping = self.svc.db.execute(
                """SELECT AVG(ping_ms) AS avg_ping, AVG(loss)*100 AS loss
                   FROM pings WHERE ((tz_naive = 0 AND timestamp > strftime('%Y-%m-%dT%H:%M:%S','now', '-24 hours')) OR (tz_naive = 1 AND timestamp > strftime('%Y-%m-%dT%H:%M:%S','now','localtime', '-24 hours')))""",
                fetch=True) or [{}]
        except Exception:
            ping = [{}]
        try:
            quota = self.svc.quota.usage()
        except Exception:
            quota = {}
        try:
            recent = list(self.svc.live_alerts)
        except Exception:
            recent = []
        return {
            "generated": DatabaseManager.now_utc().isoformat(),
            "app": f"NetPulse {__version__}",
            "live": snap,
            "quota": quota,
            "day_stats": (agg[0] if agg else {}),
            "ping_stats": (ping[0] if ping else {}),
            "recent_alerts": recent,
        }

    # ----- платформа отдела: журнал / парк / кнопки -----

    def journal_list(self, q):
        limit = max(1, min(int(q.get("limit", ["150"])[0] or 150), 500))
        source = q.get("source", [None])[0]
        text = q.get("q", [None])[0]
        return {"entries": self.svc.journal.list_entries(limit, source, text)}

    def journal_add(self, q):
        body = self._read_body()
        result = self.svc.journal.add(
            text=body.get("text"),
            source=str(body.get("source") or "manual"),
            host=body.get("host"),
            user_name=body.get("user"),
            minutes=body.get("minutes") or 0,
            request_id=body.get("request_id"))
        return (result["status"], result) if "status" in result else result

    def journal_delete(self, q):
        body = self._read_body()
        result = self.svc.journal.delete(body.get("id"))
        return (result["status"], result) if "status" in result else result

    def journal_report(self, q):
        days = q.get("days", ["30"])[0]
        rep = self.svc.journal.month_report(days)
        worst = self.svc.inventory.worst_hosts(3) if hasattr(
            self.svc, "inventory") else []
        rep["worst_hosts"] = worst
        return rep

    def hosts_list(self, q):
        return {"hosts": self.svc.inventory.list_hosts(),
                "watchdog": self.svc.watchdog.status()}

    def host_detail_ep(self, q):
        try:
            hid = int(q.get("id", ["0"])[0])
        except ValueError:
            return (400, {"error": "нужен числовой id"})
        d = self.svc.inventory.host_detail(hid)
        if d.get("error"):
            return (404, d)
        d["software"] = self.svc.softwareinv.for_host(hid, 200)
        d["karma_hist"] = self.svc.inventory.karma_history(hid)
        return d

    def software_search(self, q):
        term = q.get("q", [""])[0]
        return {"results": self.svc.softwareinv.search(term),
                "stats": self.svc.softwareinv.stats()}

    def inv_report(self, q):
        body = self._read_body()
        try:
            return self.svc.softwareinv.receive_report(body)
        except Exception as e:
            return (500, {"ok": False, "error": str(e)})

    def gpo_script(self, q, handler=None):
        """Отдаёт GPO-скрипт. Вызывается двумя путями: напрямую из do_GET
        (с handler) и через роутер — во втором случае файл уже не шлём."""
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "gpo", "inventory.ps1")
        if handler is None:
            return {"error": "внутренний вызов без handler"}
        if not os.path.isfile(path):
            self._send_json({"error": "скрипт не найден"}, 404)
            return
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            self._send_json({"error": "не читается"}, 500)
            return
        handler.send_response(200)
        handler.send_header("Content-Type",
                            "text/plain; charset=utf-8")
        handler.send_header("Content-Length", str(len(data)))
        handler.send_header(
            "Content-Disposition",
            'attachment; filename="netpulse-inventory.ps1"')
        handler.end_headers()
        try:
            handler.wfile.write(data)
        except BrokenPipeError:
            pass

    # ----- плановые работы -----

    def planner_list(self, q):
        return {"tasks": self.svc.planner.status_list(),
                "enabled": bool(self.cfg.get("planner", {}).get("enabled"))}

    def planner_done(self, q):
        body = self._read_body()
        name = str(body.get("name") or "").strip()
        actor = (getattr(self, "_cached_actor", None)
                 or str(body.get("actor") or "admin"))
        return self.svc.planner.mark_done(name, actor=actor)

    def events_feed(self, q):
        limit = max(1, min(int(q.get("limit", ["80"])[0] or 80), 300))
        hid = q.get("host_id", [None])[0]
        if hid:
            try:
                hid = int(hid)
            except ValueError:
                hid = None
        return {"events": self.svc.inventory.recent_events(limit, hid)}

    def health_recompute(self, q):
        return self.svc.inventory.recompute_health()

    def watchdog_poll(self, q):
        job_id = submit_job(self.svc.watchdog.poll_cycle)
        deadline = time.time() + 240
        while time.time() < deadline:
            j = JOBS.get(job_id, {})
            if j.get("status") != "running":
                return j.get("result") if j.get("status") == "done" \
                    else {"error": j.get("error")}
            time.sleep(1.5)
        return (504, {"error": "обход превысил таймаут"})

    def runbooks_list(self, q):
        return {"runbooks": self.svc.runbooks.list(),
                "log": self.svc.runbooks.recent_log(20)}

    def runbook_exec(self, q):
        body = self._read_body()
        rb = str(body.get("name") or "").strip()
        params = body.get("params") if isinstance(body.get("params"), dict) \
            else {}
        actor = (getattr(self, "_cached_actor", None)
                 or str(body.get("actor") or "admin"))
        res = self.svc.runbooks.execute(rb, params, actor)
        code = 200 if res.get("ok") else 400
        return (code, res)

    def backup_status_list(self, q):
        from .api.backup import backup_routes
        return backup_routes["status"](self, q)

    def backup_status_list_legacy(self, q):
        return {"backups": self.svc.backupwatch.status_list(),
                "enabled": bool(self.cfg.get("backupwatch", {})
                                .get("enabled"))}

    def backup_check_now(self, q):
        job_id = submit_job(self.svc.backupwatch.check_once)
        deadline = time.time() + 120
        while time.time() < deadline:
            j = JOBS.get(job_id, {})
            if j.get("status") != "running":
                return j.get("result") if j.get("status") == "done" \
                    else {"error": j.get("error")}
            time.sleep(1)
        return (504, {"error": "проверка превысила таймаут"})

    # ----- действия на машине -----

    def disk_forecast_ep(self, q):
        return {"forecasts": self.svc.watchdog.disk_forecast()}

    def wol_wake(self, q):
        body = self._read_body()
        return self.svc_wol().wake(body.get("host"))

    def rdp_download(self, q, handler):
        host = (q.get("host", [""])[0] or "").strip()
        if not SAFE_TARGET.match(host):
            self._send_json({"error": "некорректный хост"}, 400)
            return
        content = (
            "screen mode id:i:2\r\n"
            f"full address:s:{host}\r\n"
            "username:s:\r\n"
            "compression:i:1\r\n"
            "audiomode:i:0\r\n"
        )
        data = content.encode("utf-16-le")
        handler.send_response(200)
        handler.send_header("Content-Type", "application/x-rdp")
        handler.send_header("Content-Length", str(len(data)))
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", host)[:40]
        handler.send_header(
            "Content-Disposition",
            f'attachment; filename="{safe or "session"}.rdp"')
        handler.end_headers()
        try:
            handler.wfile.write(data)
        except BrokenPipeError:
            pass

    def svc_wol(self):
        from .wol import WolController
        if not hasattr(self, "_wol"):
            self._wol = WolController(self.svc)
        return self._wol

    # ----- инфраструктура: роутеры / свитчи / серверы -----

    def infra_list(self, q):
        return {"devices": self.svc.infra.device_list(),
                "gateway": self.svc.infra.gateway_ip(),
                "community": (self.cfg.get("infra") or {}).get("community",
                                                               "public")}

    def infra_scan(self, q):
        body = self._read_body()
        community = str(body.get("community") or "").strip() or None
        job_id = submit_job(lambda: self.svc.infra.scan_infra(community))
        deadline = time.time() + 240
        while time.time() < deadline:
            j = JOBS.get(job_id, {})
            if j.get("status") != "running":
                return j.get("result") if j.get("status") == "done" \
                    else {"error": j.get("error")}
            time.sleep(1.5)
        return (504, {"error": "опрос превысил таймаут"})

    def infra_dtype(self, q):
        body = self._read_body()
        try:
            hid = int(body.get("host_id") or 0)
        except (ValueError, TypeError):
            return (400, {"error": "нужен host_id"})
        return self.svc.infra.set_dtype(hid, str(body.get("dtype") or ""))

    def ids_wl_add(self, q):
        body = self._read_body()
        rule = {k: str(body.get(k) or "").strip()
                for k in ("process", "ports", "path")}
        rule = {k: v for k, v in rule.items() if v}
        if not rule:
            return (400, {"error": "пустое правило"})
        cfg_ids = self.cfg.setdefault("ids", {})
        wl = cfg_ids.setdefault("whitelist", [])
        if rule not in wl:
            wl.append(rule)
        from .config import save_config
        save_config(self.cfg)
        try:
            self.svc.push_alert("IDS_WL", f"Whitelist +: {rule}", "security",
                                rate=10)
        except Exception:
            pass
        return {"ok": True, "whitelist": wl}

    # ----- самодиагностика и карта для ИИ -----

    def whoami(self, q):
        user = getattr(self, "_cached_actor", None) or "admin"
        role = getattr(self, "_cached_role", None) or "admin"
        return {"user": user, "role": role,
                "auth_enabled": bool(self.cfg.get("web_auth_enabled"))}

    def audit(self, q):
        limit = min(int(q.get("limit", ["100"])[0] or 100), 500)
        rows = self.svc.db.execute(
            """SELECT timestamp, user, ip, action, status, details
               FROM audit_log ORDER BY id DESC LIMIT ?""",
            (limit,), fetch=True) or []
        return {"entries": rows}

    def swagger(self, q):
        """OpenAPI 3.0 — генерируется из роутов и docstring'ов."""
        def op(handler):
            doc = (getattr(Api, handler).__doc__ or handler)
            return {"summary": doc.strip().split("\n")[0][:120],
                    "responses": {"200": {"description": "OK"}}}
        paths = {}
        for name, handler in ROUTES_GET.items():
            paths[f"/api/{name}"] = {"get": op(handler)}
        for name, handler in ROUTES_POST.items():
            paths[f"/api/{name}"] = {"post": op(handler)}
        for p in ("/journal.txt", "/journal.csv", "/report.txt",
                  "/api/stream", "/api/rdp", "/api/gposcript"):
            paths[p] = {"get": {"summary": "специальный путь (файл/поток)"}}
        return {"openapi": "3.0.3",
                "info": {"title": "NetPulse API", "version": __version__},
                "servers": [{"url": "/"}],
                "paths": paths}

    def map(self, q):
        """Данные топологии: главный узел, шлюз, устройства (обогащены SNMP)."""
        devices = self.svc.infra.device_list()
        gw = self.svc.infra.gateway_ip()
        try:
            self_name = socket.gethostname()
        except Exception:
            self_name = "self"
        lan_rows = self.svc.db.execute(
            "SELECT ip, mac, alias, hostname, vendor, last_seen FROM lan_devices ORDER BY last_seen DESC",
            fetch=True,
        ) or []
        lan_by_ip = {}
        ip_by_mac = {}
        for row in lan_rows:
            if not row.get("ip"):
                continue
            if row["ip"] in lan_by_ip:
                continue
            lan_by_ip[row["ip"]] = row
            if mac := mac_iso(row.get("mac") or ""):
                ip_by_mac.setdefault(mac, row["ip"])

        self_ip = ""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
                route.connect((gw or "8.8.8.8", 80))
                self_ip = route.getsockname()[0]
        except OSError:
            pass

        nodes = []
        by_ip = {}

        def add(ip, name, kind, host=None, local=False):
            host = host or {}
            lan = lan_by_ip.get(ip, {})
            online = True if local or host.get("online") else (
                False if host.get("last_seen") else None
            )
            node = {
                "id": ip or "netpulse-local", "name": name, "ip": ip, "kind": kind,
                "alias": lan.get("alias") or "", "hostname": lan.get("hostname") or "",
                "mac": lan.get("mac") or "", "online": online, "karma": host.get("health_score"),
                "sys_name": host.get("sys_name") or "", "sys_descr": host.get("sys_descr") or "",
                "uptime_h": host.get("uptime_h"), "snmp": bool(host.get("snmp_at")),
                "vendor": host.get("vendor") or lan.get("vendor") or "", "os": host.get("os") or "",
                "last_seen": lan.get("last_seen") or host.get("last_seen"),
                "layer": self._map_layer(kind, online, ip, gw),
            }
            nodes.append(node)
            if ip:
                by_ip[ip] = node
            return node["id"]

        observer = add(self_ip, self_name, "master", local=True)
        links = []
        if gw and gw not in by_ip:
            add(gw, "Шлюз", "router", next((h for h in devices if h.get("ip") == gw), None))
            links.append({"source": observer, "target": gw, "kind": "default_route"})
        for host in devices:
            ip = host.get("ip")
            if ip and ip not in by_ip:
                add(ip, host["name"], host.get("dtype") or "host", host)
        for ip in lan_by_ip:
            if ip not in by_ip:
                add(ip, ip, "host")

        ports = self.svc.db.execute(
            "SELECT mac, switch_ip, if_name, timestamp FROM l2_ports ORDER BY timestamp DESC",
            fetch=True,
        ) or []
        for row in ports:
            target = ip_by_mac.get(mac_iso(row.get("mac") or ""))
            switch = row.get("switch_ip")
            if not target or not switch or switch == target:
                continue
            if switch not in by_ip:
                add(switch, switch, "switch")
            links.append({"source": switch, "target": target, "kind": "bridge_fdb",
                          "port": row.get("if_name"), "observed_at": row.get("timestamp")})
        return {"nodes": nodes, "links": links, "self_ip": self_ip, "gateway": gw}

    def _map_layer(self, kind, online, ip, gw):
        """Логический слой топологии для визуальной группировки."""
        if kind == "router":
            return "wan"
        if kind == "switch":
            return "sw"
        if kind in ("server", "infra"):
            return "srv"
        if kind == "pc":
            return "pc"
        return "offline" if not online else "host"

    def infra_diff(self, q):
        try:
            hid = int(q.get("id", ["0"])[0])
        except ValueError:
            return (400, {"error": "нужен числовой id"})
        return self.svc.infra.snap_diff(hid)

    def healing_status(self, q):
        return self.svc.healing.status_list()

    def customchecks(self, q):
        return self.svc.customchecks.results()

    def customchecks_run(self, q):
        return self.svc.customchecks.run_all(force=True)

    # ----- новые идеи сисадмина -----

    def sla_ep(self, q):
        return {"devices": self.svc.sla_period(
            days=int(q.get("days", ["30"])[0]))}

    def geo_ep(self, q):
        return self.svc.geo_attack_map(limit=int(q.get("limit", ["150"])[0]))

    def ram_forecast_ep(self, q):
        return self.svc.ram_forecast()

    def l2_map_ep(self, q):
        mac = (q.get("mac", [""])[0] or "").strip()
        return {
            "status": self.svc.l2map.status(),
            "ports": self.svc.l2map.ports_for(mac) if mac else self.svc.l2map.last_ports,
            "lldp": self.svc.l2map.last_lldp,
        }

    def ptrs_ep(self, q):
        upd = self.svc.l2map.resolve_ptrs()
        return {"updated": upd}

    def mtr_history_ep(self, q):
        return {"entries": self.svc.mtr_history(
            hours=int(q.get("hours", ["24"])[0]))}

    def cve_status(self, q):
        st = self.svc.cve.status()
        st["enabled"] = bool(self.cfg.get("cve", {}).get("enabled"))
        return st

    def cve_scan(self, q):
        rows = self.svc.db.execute(
            """SELECT name, version FROM sw_inventory
               LIMIT 100""", fetch=True) or []
        products = [(r["name"], r["version"]) for r in rows]
        found = self.svc.cve.check_products(products)
        return {"found": found, "products": len(products), "status": self.svc.cve.status()}

    def operations_state(self, q):
        ops = getattr(self.svc, 'operations', None)
        if not ops:
            return (503, {'error': 'Модуль операций недоступен'})
        return {'role': self._cached_role, 'summary': ops.summary(), 'devices': ops.devices(q.get('search', [''])[0], q.get('site', [''])[0], q.get('tag', [''])[0]),
                'incidents': ops.incidents(q.get('status', [''])[0]),
                'deliveries': self.svc.notifications.history(), 'health': health_report(self.svc)}

    def device_detail(self, q):
        return self.svc.operations.device(q.get('id', [''])[0])

    def incident_detail(self, q):
        return self.svc.operations.incident(q.get('id', [''])[0])

    def device_metadata(self, q):
        return self.svc.operations.save_context(self._read_body())

    def incident_change(self, q):
        return self.svc.operations.change_incident(self._read_body(), self._cached_actor or 'admin')

    def incident_create(self, q):
        body = self._read_body()
        device = body.get('device_id', '')
        if device:
            self.svc.operations.device(device)
        ident, _ = self.svc.operations.open_incident(device, body.get('title', ''), body.get('severity', 'warning'), actor=self._cached_actor or 'admin')
        return self.svc.operations.incident(ident)

    def device_configuration(self, q):
        if self._cached_role != 'admin':
            return (403, {'error': 'Требуются права администратора'})
        return onboarding.configuration(self.svc)

    def device_save(self, q):
        return onboarding.save_device(self.svc, self._read_body())

    def device_probe(self, q):
        device = onboarding.validate(self._read_body())
        return {'job': submit_job(lambda: onboarding.probe(device))}

    def notifications_test(self, q):
        ids = self.svc.notifications.enqueue('Проверка доставки', 'Тестовое уведомление NetPulse по команде администратора')
        return {'queued': len(ids), 'ids': ids}

    def alertmanager_receive(self, q):
        result = self.svc.operations.receive_alerts(self._read_body())
        for title, message in result.pop('notifications'):
            self.svc.notifications.enqueue(title, message)
        return result

    def health_get(self, q):
        return health_routes["health"](self, q)

    def health_get_legacy(self, q):
        return health_report(self.svc)

    def mikrotik_status(self, q):
        monitor = getattr(self.svc, 'mikrotik', None)
        return monitor.status() if monitor else {'enabled': False, 'devices': [], 'error': '', 'checked_at': None}

    def mikrotik_poll(self, q):
        monitor = getattr(self.svc, 'mikrotik', None)
        if not monitor:
            return (503, {'error': 'MikroTik collector unavailable'})
        return {'job': submit_job(monitor.poll)}

    def proxmox_status(self, q):
        return self.svc.proxmox.status()

    def proxmox_poll(self, q):
        return self.svc.proxmox.poll()

    def l2_scan(self, q):
        return self.svc.l2map.scan()

    def mtr_fan(self, q):
        return self.svc.mtr.stats()

    def report_pdf(self, q):
        return self.svc.weekly_report_text_ep()

    def selftest(self, q):
        return health_routes["selftest"](self, q)

    def selftest_legacy(self, q):
        checks = []

        def add(name, ok, info=""):
            checks.append({"name": name, "ok": bool(ok), "info": str(info)[:140]})

        try:
            tables = {r["name"] for r in (self.svc.db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'",
                fetch=True) or [])}
            need = {"hosts", "events", "journal", "runbook_log",
                    "backup_status", "planner_state", "sw_inventory",
                    "traffic", "pings", "alerts", "lan_devices",
                    "karma_history", "disk_history"}
            missing = need - tables
            add("БД: таблицы", not missing,
                f"нет: {','.join(sorted(missing))}" if missing
                else f"{len(tables)} таблиц")
        except Exception as e:
            add("БД", False, e)

        for name in ("journal", "inventory", "watchdog", "runbooks",
                     "backupwatch", "planner", "softwareinv"):
            try:
                getattr(self.svc, name)
                add(f"модуль {name}", True)
            except Exception as e:
                add(f"модуль {name}", False, e)

        try:
            import shutil
            free = shutil.disk_usage(os.getcwd()).free
            add("диск", free > 1e9, f"{free / 1e9:.1f} GB свободно")
        except Exception as e:
            add("диск", False, e)

        try:
            st = self.svc.watchdog.status()
            add("watchdog", True,
                f"enabled={st['enabled']}, running={st['running']}")
        except Exception as e:
            add("watchdog", False, e)

        ok_all = all(c["ok"] for c in checks)
        return {"ok": ok_all, "version": __version__, "checks": checks}

    def meta(self, q):
        return health_routes["meta"](self, q)

    def meta_legacy(self, q):
        try:
            cfg = redact_audit(json.loads(json.dumps(self.cfg)))
            if (cfg.get("webhook") or {}).get("url"):
                cfg["webhook"]["url"] = "***"
        except Exception:
            cfg = {}
        tables = [r["name"] for r in (self.svc.db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name",
            fetch=True) or [])]
        modules = {}
        for name in ("journal", "inventory", "watchdog", "runbooks",
                     "backupwatch", "planner", "softwareinv", "wol"):
            mod = sys.modules.get(f"netpulse.{name}")
            if mod:
                modules[name] = (mod.__doc__ or "").strip().split("\n")[0]
        return {
            "app": f"NetPulse {__version__}",
            "endpoints_get": sorted(ROUTES_GET.keys()),
            "endpoints_post": sorted(ROUTES_POST.keys()),
            "special_paths": ["/api/stream", "/api/rdp", "/api/gposcript",
                              "/journal.txt", "/journal.csv", "/report.txt",
                              "/metrics"],
            "db_tables": tables,
            "config": cfg,
            "modules": modules,
        }

    # ----- служебное -----

    def _read_body(self):
        body = getattr(self, "_cached_body", None)
        return body if isinstance(body, dict) else {}


ROUTES_GET = {
    'operations': 'operations_state', 'device': 'device_detail', 'incident': 'incident_detail',
    'deviceconfig': 'device_configuration', 'health': 'health_get',
    "state": "state", "history": "history", "dbhistory": "db_history",
    "interfaces": "interfaces", "connections": "connections",
    "topprocesses": "top_processes",
    "apps": "apps", "appnewconn": "app_new_connections",
    "appexe": "app_exe",
    "idsfeed": "ids_feed", "firewallrules": "firewall_rules",
    "ping": "ping_probe", "trace": "trace", "traceall": "trace_targets",
    "dnsbest": "dns_best", "dnsresolve": "dns_resolve",
    "speedtest": "speedtest", "uploadtest": "speedtest_upload",
    "speedlog": "speedtest_log",
    "mtrstats": "mtr_stats", "landevices": "lan_devices",
    "capturestate": "capture_state",
    "securityresult": "security_result",
    "alerts": "alerts", "ai": "ai_stats",
    "settings": "settings_get", "backuplist": "backup_list",
    "audit": "audit",
    "journal": "journal_list", "journalreport": "journal_report",
    "hosts": "hosts_list", "hostdetail": "host_detail_ep",
    "events": "events_feed", "runbooks": "runbooks_list",
    "backupstatus": "backup_status_list",
    "planner": "planner_list", "softsearch": "software_search",
    "gposcript": "gpo_script", "diskforecast": "disk_forecast_ep",
    "selftest": "selftest", "meta": "meta", "whoami": "whoami",
    "infra": "infra_list", "infradtype": "infra_dtype",
    "infradiff": "infra_diff", "healing": "healing_status",
    "map": "map", "swagger": "swagger",
    "customchecks": "customchecks",
    "sla": "sla_ep", "geomap": "geo_ep", "ramforecast": "ram_forecast_ep",
    "l2map": "l2_map_ep", "ptrs": "ptrs_ep",
    "mtrhistory": "mtr_history_ep",
    "mikrotik": "mikrotik_status",
    "cvestatus": "cve_status", "proxmox": "proxmox_status",
    "reportpdf": "report_pdf",
    "clusterstatus": "cluster_status",
    "sessions": "sessions_get",
}
ROUTES_POST = {
    'devicemeta': 'device_metadata', 'incidentchange': 'incident_change', 'incidentcreate': 'incident_create',
    'refresh': 'refresh', 'logout': 'logout', 'sessionsrevoke': 'sessions_revoke',
    'alertmanager': 'alertmanager_receive',
    'devicesave': 'device_save', 'deviceprobe': 'device_probe', 'notificationtest': 'notifications_test',
    "settings": "settings_post",
    "alertsack": "alerts_ack", "aitrain": "ai_train",
    "securityscan": "security_scan", "mtrstart": "mtr_start",
    "mtrstop": "mtr_stop", "lanscan": "lan_scan", "lanscanjob": "lan_scan_job",
    "portscan": "port_scan", "capturestart": "capture_start",
    "capturestop": "capture_stop",
    "fwblockip": "firewall_block_ip", "fwblockapp": "firewall_block_app",
    "fwunblock": "firewall_unblock",
    "backuprun": "backup_run", "backupjob": "backup_job", "backupverify": "backup_verify",
    "journaladd": "journal_add", "journaldel": "journal_delete",
    "runbookexec": "runbook_exec", "watchdogpoll": "watchdog_poll",
    "healthrecompute": "health_recompute", "backupcheck": "backup_check_now",
    "plannerdone": "planner_done", "invreport": "inv_report",
    "wol": "wol_wake", "lanalias": "lan_alias",
    "infrascan": "infra_scan", "infradtype": "infra_dtype",
    "idswl": "ids_wl_add", "customchecksrun": "customchecks_run",
    "l2scan": "l2_scan", "cvescan": "cve_scan",
    "mikrotikpoll": "mikrotik_poll",
    "proxmoxpoll": "proxmox_poll", "mtrfan": "mtr_fan",
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    api: Api = None
    server_version = f"NetPulse/{__version__}"

    def log_message(self, fmt, *args):
        pass

    # ---------- auth ----------

    def _identity(self, qs=None):
        """(имя, роль) вошедшего пользователя или None."""
        cfg = self.api.cfg
        if not cfg.get("web_auth_enabled"):
            return ("admin", "admin")     # локальный режим без auth
        candidates = []
        admins = cfg.get("web_admins") or []
        if isinstance(admins, list):
            for a in admins:
                if isinstance(a, dict) and a.get("token"):
                    candidates.append((str(a.get("name") or "?"),
                                       str(a["token"]), "admin"))
        users = cfg.get("web_users") or []
        if isinstance(users, list):
            for u in users:
                if isinstance(u, dict) and u.get("token"):
                    role = str(u.get('role', 'viewer'))
                    if role not in ('admin', 'operator', 'viewer'):
                        role = 'viewer'
                    candidates.append((str(u.get("name") or "?"),
                                       str(u["token"]), role))
        if cfg.get("web_token"):
            candidates.append(("admin", str(cfg["web_token"]), "admin"))
        if not candidates:
            return None                  # auth включён, но нет ни одного токена — доступ закрыт
        supplied = [self.headers.get("X-Auth", "")]
        cookie = self.headers.get("Cookie", "") or ""
        for cname in ("np_session", "np_token"):
            m = re.search(rf"(?:^|;\s*){cname}=([^\s;]+)", cookie)
            if m:
                supplied.append(m.group(1))
        # токен в query-строке НЕ принимаем (утечка в логах/referrer)
        for name, tok, role in candidates:
            for s in supplied:
                if s and hmac.compare_digest(s.encode("utf-8"),
                                             tok.encode("utf-8")):
                    return (name, role)
        # T2: токен из сессионной cookie np_session.
        if (self.api.cfg.get('auth') or {}).get('sessions_enabled'):
            cookie = self.headers.get("Cookie") or ""
            for part in cookie.split(";"):
                part = part.strip()
                if part.startswith("np_session="):
                    session_token = part[len("np_session="):]
                    if session_token:
                        supplied.append(session_token)
                    break
        # T2: короткоживущий access-токен из серверной сессии.
        if (self.api.cfg.get('auth') or {}).get('sessions_enabled'):
            db = getattr(self.api.svc, 'db', None)
            if db is not None:
                for s in supplied:
                    if not s:
                        continue
                    rows = db.execute(
                        'SELECT user, role, expires_at FROM auth_sessions WHERE token=?',
                        (s,), fetch=True) or []
                    if rows and float(rows[0]['expires_at']) > time.time():
                        return (str(rows[0]['user']), str(rows[0]['role']))
        return None

    def _receiver_authed(self):
        env = (self.api.cfg.get('alertmanager') or {}).get('token_env', 'NP_ALERTMANAGER_TOKEN')
        expected = os.environ.get(env, '')
        supplied = self.headers.get('Authorization', '')
        return bool(expected and supplied.startswith('Bearer ') and hmac.compare_digest(supplied[7:].encode(), expected.encode()))

    def _metrics_authed(self):
        env_name = (self.api.cfg.get('metrics') or {}).get('token_env', 'NP_METRICS_TOKEN')
        expected = os.environ.get(env_name, '')
        supplied = self.headers.get('Authorization', '')
        return bool(expected and supplied.startswith('Bearer ') and
                    hmac.compare_digest(supplied[7:].encode(), expected.encode()))

    def _authed(self, qs=None):
        ident = self._identity(qs)
        self._user = ident[0] if ident else None
        self._user_role = ident[1] if ident else None
        return ident is not None

    def _role(self):
        return getattr(self, "_user_role", "admin") or "admin"

    def _allowed_origins(self):
        """Список разрешённых CORS-origin'ов.
        По умолчанию — только собственный origin сервера (same-origin),
        плюс явный список из конфига web_cors_origins."""
        origins = set()
        own = self._own_origin()
        if own:
            origins.add(own)
        for o in (self.api.cfg.get("web_cors_origins") or []):
            if isinstance(o, str) and o.strip():
                origins.add(o.strip().rstrip("/"))
        return origins

    def _own_origin(self):
        host = self.headers.get("Host") or ""
        if host:
            scheme = "https" if isinstance(self.connection, ssl.SSLSocket) else "http"
            return f"{scheme}://{host}".rstrip("/")
        return None

    def _origin_allowed(self):
        """Проверка Origin: если заголовок есть и не в allowlist — запрет."""
        origin = (self.headers.get("Origin") or "").strip().rstrip("/")
        if not origin:
            return True
        return origin in self._allowed_origins()

    def _cors_headers(self):
        origin = (self.headers.get("Origin") or "").strip().rstrip("/")
        if origin and origin in self._allowed_origins():
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            if self.headers.get("Access-Control-Request-Headers"):
                self.send_header(
                    "Access-Control-Allow-Headers",
                    "Content-Type, X-Auth, X-CSRF-Token")
            if self.headers.get("Access-Control-Request-Method"):
                self.send_header(
                    "Access-Control-Allow-Methods",
                    "GET, POST, OPTIONS")

    def do_OPTIONS(self):
        """CORS preflight: разрешаем только из allowlist.
        Preflight НЕ требует авторизации — браузер шлёт его без куков/токенов."""
        if not self._origin_allowed():
            self._send_json({"error": "cors: origin forbidden"}, 403)
            return
        self.send_response(204)
        self._cors_headers()
        self._sec()
        self.end_headers()

    def _sec(self, csp=None):
        """Заголовки безопасности на каждый ответ."""
        policy = csp or (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:")
        for k, v in (("X-Frame-Options", "DENY"),
                     ("X-Content-Type-Options", "nosniff"),
                     ("Referrer-Policy", "no-referrer"),
                     ("Content-Security-Policy", policy)):
            self.send_header(k, v)

    # ---------- ответы ----------

    def _send_json(self, obj, code=200, extra_headers=None):
        payload = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self._cors_headers()
        self._sec()
        if extra_headers:
            for _k, _v in extra_headers.items():
                self.send_header(_k, _v)
        self.end_headers()
        self.wfile.write(payload)

    def _send_file(self, path, download_name=None):
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            self._send_json({"error": "not found"}, 404)
            return
        ext = os.path.splitext(path)[1].lower()
        ctype = MIME.get(ext, "application/octet-stream")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if ext in (".js", ".css", ".html"):
            self.send_header("Cache-Control", "no-cache")
        self._sec()
        if download_name:
            self.send_header("Content-Disposition",
                             f'attachment; filename="{download_name}"')
        self.end_headers()
        self.wfile.write(data)

    def _static(self, rel):
        rel = unquote(rel).lstrip("/")
        full = os.path.normpath(os.path.join(WEB_DIR, rel))
        root = os.path.normpath(WEB_DIR)
        if full != root and not full.startswith(root + os.sep):
            self._send_json({"error": "forbidden"}, 403)
            return
        if not os.path.isfile(full):
            self._static("index.html")
            return
        self._send_file(full)

    # ---------- GET ----------

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        qs = parse_qs(parsed.query)
        # ThreadingHTTPServer переиспользует потоки keep-alive: состояние
        # предыдущего запроса не должно просочиться в текущий.
        self.api._cached_body = None
        self.api._cached_actor = None
        self.api._cached_role = None

        ip = self.client_address[0]
        if _allowlist_denied(ip, getattr(self.api, "cfg", None)):
            logger.warning(f"[ALLOWLIST] GET {path} denied from {ip}")
            self._send_json({"error": "forbidden: IP вне разрешённых сетей"},
                            403)
            return
        if path in ('/healthz', '/readyz'):
            ready = health_report(self.api.svc)['status'] == 'ok' if path == '/readyz' else True
            self._send_json({'status': 'ok' if ready else 'degraded'}, 200 if ready else 503)
            return
        wait = _auth_blocked(ip, getattr(self.api.svc, 'db', None))
        if wait:
            self._send_json(
                {"error": f"слишком много неудачных попыток, подождите {wait} c"},
                429)
            return

        if path == "/api/docs":
            html = """<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NetPulse API — Swagger UI</title>
<link rel="stylesheet" href="/vendor/swagger-ui/swagger-ui.css">
<style>html,body,#swagger { height:100%; margin:0 } body { background:#fafafa }</style>
</head><body><div id="swagger"></div>
<script src="/vendor/swagger-ui/swagger-ui-bundle.js"></script>
<script src="/vendor/swagger-ui/swagger-ui-standalone-preset.js"></script>
<script>
new SwaggerUIBundle({ url: '/api/swagger', dom_id:'#swagger', deepLinking:true,
  presets:[SwaggerUIBundle.presets.apis, SwaggerUIStandalonePreset],
  layout:'BaseLayout', displayRequestDuration:true });
</script></body></html>"""
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            body = html.encode("utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._sec()
            self.end_headers()
            self.wfile.write(body)
            return

        if (path.startswith("/api/") or path == "/metrics"
                or path in ("/journal.txt", "/journal.csv", "/report.txt")):
            if not self._authed(qs) and not (path == "/metrics" and self._metrics_authed()):
                name = path[len("/api/"):] if path.startswith("/api/") else ""
                if name not in PUBLIC_ENDPOINTS:
                    if self.headers.get('X-Auth'):
                        _auth_fail(ip, path, 'GET', getattr(self.api.svc, 'db', None))
                    # GET без токена: 401 + alert, НО без накопления блока —
                    # SPA до входа легитимно делает пачку polling-запросов,
                    # иначе собственный фронт блокирует loopback (self-DoS).
                    try:
                        self.api.svc.push_alert(
                            "AUTH_FAIL",
                            f"Неаутентифицированный GET {path} с {ip}",
                            "security", rate=120)
                    except Exception:
                        pass
                    self._send_json({"error": "unauthorized"}, 401)
                    return
                # Публичные эндпоинты обрабатываются общей dispatch ниже —
                # она умеет tuple-ответы и единообразно обрабатывает ошибки.
                pass
            self.api._cached_actor = getattr(self, "_user", None) or "admin"
            self.api._cached_role = getattr(self, "_user_role", None) or "admin"

        if path == "/":
            self._static("index.html")
            return

        if path == "/metrics":
            self._prometheus()
            return

        if path == "/api/stream":
            name = "stream"
            self.api.stream(qs, self)
            return

        if path == "/api/rdp":
            self.api.rdp_download(qs, self)
            return

        if path == "/api/gposcript":
            self.api.gpo_script(qs, self)
            return

        if path.startswith("/api/"):
            name = path[len("/api/"):]
            handler_name = ROUTES_GET.get(name)
            if not handler_name:
                self._send_json({"error": "unknown endpoint"}, 404)
                return
            if name in VIEWER_READ_DENIED:
                ident = self._identity(qs)
                if ident and ident[1] == "viewer":
                    self._send_json({"error": "forbidden: недостаточно прав для просмотра"}, 403)
                    return
            try:
                result = getattr(self.api, handler_name)(qs)
                if isinstance(result, tuple):
                    self._send_json(result[1], result[0])
                else:
                    self._send_json(result)
            except JournalUnavailable as error:
                self._send_json({"ok": False, "error": str(error)}, error.status)
            except BrokenPipeError:
                pass
            except (ValueError, TypeError, KeyError, IndexError) as e:
                self._send_json({"error": f"неверный запрос: {e}"}, 400)
            except Exception as e:
                self._send_json({'error': 'Внутренняя ошибка; проверьте журнал сервера'}, 500)
            return

        if path == "/journal.csv":
            try:
                days = min(max(int(qs.get("days", ["30"])[0] or 30), 1), 365)
            except ValueError:
                days = 30
            try:
                import csv as _csv
                import io as _io
                buf = _io.StringIO()
                w = _csv.writer(buf, delimiter=";", lineterminator="\r\n")
                w.writerow(["Дата/время", "Источник", "Кто/где",
                            "Машина", "Минуты", "Запись"])
                try:
                    rows = self.api.svc.journal.list_entries(1000)
                except Exception:
                    rows = []
                for e in rows:
                    w.writerow([e["timestamp"][:19], e["source"],
                                e["user_name"] or "", e["host"] or "",
                                e["minutes"] or 0, e["text"]])
                data = buf.getvalue().encode("utf-8-sig")
                self.send_response(200)
                self.send_header("Content-Type",
                                 "text/csv; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header(
                    "Content-Disposition",
                    f'attachment; filename="netpulse_journal_{days}d.csv"')
                self.end_headers()
                self.wfile.write(data)
            except Exception as e:
                self._send_json({'error': 'Внутренняя ошибка; проверьте журнал сервера'}, 500)
            return

        if path == "/journal.txt":
            try:
                days = min(max(int(qs.get("days", ["30"])[0] or 30), 1), 365)
            except ValueError:
                days = 30
            try:
                body = platform_report_text(self.api.svc, days)
                self.send_response(200)
                self.send_header("Content-Type",
                                 "text/plain; charset=utf-8")
                self.send_header("Content-Length",
                                 str(len(body.encode("utf-8-sig"))))
                self.send_header(
                    "Content-Disposition",
                    f'attachment; filename="netpulse_otchet_{days}d.txt"')
                self.end_headers()
                self.wfile.write(body.encode("utf-8-sig"))
            except Exception as e:
                self._send_json({'error': 'Внутренняя ошибка; проверьте журнал сервера'}, 500)
            return

        if path == "/report.txt":
            try:
                data = self.api.report_data({})
                lines = [
                    "=" * 56,
                    f"NETPULSE ОТЧЁТ  ({data['generated'][:19]})",
                    "=" * 56,
                    "",
                    f"Качество связи : {data['live']['quality']['label']} "
                    f"({data['live']['quality']['score']}/100)",
                    f"Скорость       : down {data['live']['down_kbps']} KB/s | "
                    f"up {data['live']['up_kbps']} KB/s",
                    f"Пинг           : {data['live']['ping']['current']} ms "
                    f"(джиттер {data['live']['ping']['jitter']}, "
                    f"потери {data['live']['ping']['loss_pct']}%)",
                    f"Квота день     : {data['quota'].get('daily_used_mb')} MB "
                    f"/ {data['quota'].get('daily_limit_mb') or 'без лимита'} MB",
                    f"За 24ч         : avg "
                    f"{round((data['day_stats'].get('avg_kbps') or 0), 1)} KB/s, пик "
                    f"{round((data['day_stats'].get('max_kbps') or 0), 0)} KB/s",
                    "",
                    "Последние алерты:",
                ]
                for a in data["recent_alerts"][:15]:
                    lines.append(f"  [{a['timestamp'][:19]}] {a['type']}: {a['message']}")
                body = "\n".join(lines).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Content-Disposition",
                                 'attachment; filename="netpulse_report.txt"')
                self.end_headers()
                self.wfile.write(body)
            except Exception as e:
                self._send_json({'error': 'Внутренняя ошибка; проверьте журнал сервера'}, 500)
            return

        self._static(path)

    def _prometheus(self):
        try:
            body = render_metrics(self.api.svc).encode('utf-8')
        except Exception as e:
            logger.exception("metrics render failed: %s", e)
            self._send_json({'error': 'Внутренняя ошибка; проверьте журнал сервера'}, 500)
            return
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain; version=0.0.4; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self._sec()
        self.end_headers()
        self.wfile.write(body)

    # ---------- POST ----------

    def do_POST(self):
        # Always close after POST: rejected/partial bodies cannot become another request.
        self.close_connection = True
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")
        qs = parse_qs(parsed.query)
        self.api._cached_body = None
        self.api._cached_actor = None
        self.api._cached_role = None
        if not path.startswith("/api/"):
            self._send_json({"error": "unknown endpoint"}, 404)
            return

        ip = self.client_address[0]
        if _allowlist_denied(ip, getattr(self.api, "cfg", None)):
            logger.warning(f"[ALLOWLIST] POST {path} denied from {ip}")
            self._send_json({"error": "forbidden: IP вне разрешённых сетей"},
                            403)
            return
        wait = _auth_blocked(ip, getattr(self.api.svc, 'db', None))
        if wait:
            self._send_json(
                {"error": f"слишком много неудачных попыток, подождите {wait} c"},
                429)
            return

        is_login = path == "/api/login"
        is_refresh = path == "/api/refresh"
        is_logout = path == "/api/logout"
        is_receiver = path == '/api/alertmanager'
        receiver_authorized = is_receiver and self._receiver_authed()
        if is_receiver and not receiver_authorized:
            self._send_json({'error': 'unauthorized receiver'}, 401)
            return
        if not is_login and not is_refresh and not is_logout:
            if not receiver_authorized and not self._authed(qs):
                just_blocked = _auth_fail(ip, path, "POST",
                                          getattr(self.api.svc, 'db', None))
                try:
                    self.api.svc.push_alert(
                        "AUTH_FAIL",
                        f"Неудачная авторизация (POST {path}) с {ip}" +
                        (" — IP заблокирован" if just_blocked else ""),
                        "security", rate=60)
                except Exception:
                    pass
                self._send_json({"error": "unauthorized"}, 401)
                return
            # анти-CSRF: мутации только честным JSON + кастомный заголовок
            ctype = (self.headers.get("Content-Type") or "").lower()
            if "application/json" not in ctype:
                self._send_json(
                    {"error": "нужен Content-Type: application/json"}, 415)
                return
            # анти-CSRF: запрет мутаций с чужим Origin (cross-site request)
            if not self._origin_allowed():
                self._send_json(
                    {"error": "csrf: недопустимый Origin"}, 403)
                return

            # CSRF / X-Auth логика:
            # - X-Auth (bearer-токен в заголовке) не уязвим к CSRF — проверка не нужна.
            # - Сессионная кука (np_session) уязвима к CSRF — требуем X-CSRF-Token.
            # Если есть валидная сессия через cookie + верный X-CSRF-Token, X-Auth не обязателен.
            has_xauth = bool(self.headers.get("X-Auth"))
            has_cookie = bool(self.headers.get("Cookie"))
            session_via_cookie = False
            if has_cookie and not has_xauth:
                csrf_cfg = (self.api.cfg.get("web_session") or {})
                if csrf_cfg.get("csrf_enabled", True):
                    csrf_token = self.headers.get("X-CSRF-Token") or ""
                    session_token = None
                    for part in (self.headers.get("Cookie") or "").split(";"):
                        part = part.strip()
                        if part.startswith("np_session="):
                            session_token = part[len("np_session="):]
                            break
                    db_svc = getattr(self.api.svc, 'db', None)
                    if session_token and db_svc:
                        row = db_svc.execute(
                            "SELECT csrf_token FROM auth_sessions WHERE token=?",
                            (session_token,), fetch=True)
                        if (row and row[0].get("csrf_token")
                                and row[0]["csrf_token"] == csrf_token):
                            session_via_cookie = True
                        else:
                            self._send_json(
                                {"error": "csrf: неверный или отсутствующий токен"}, 403)
                            return
                    elif not session_token:
                        self._send_json({"error": "csrf: сессия не найдена"}, 403)
                        return
                else:
                    # CSRF отключён в конфиге, кука достаточна
                    session_via_cookie = True

            # X-Auth обязателен только при включённой авторизации
            # и только если нет валидной сессии через cookie
            if (self.api.cfg.get("web_auth_enabled") and not receiver_authorized
                    and not has_xauth and not session_via_cookie):
                self._send_json({"error": "нужен заголовок X-Auth"}, 403)
                return

        name = path[len("/api/"):]
        if self.headers.get('Transfer-Encoding'):
            self._send_json({'error': 'transfer encoding not supported'}, 400)
            return
        lengths = self.headers.get_all('Content-Length', [])
        try:
            if len(lengths) > 1:
                raise ValueError('duplicate length')
            length = int(lengths[0]) if lengths else 0
            if length < 0:
                raise ValueError('negative length')
        except ValueError:
            self._send_json({'error': 'invalid Content-Length'}, 400)
            return
        if length > 1024 * 1024:
            self._send_json({'error': 'request exceeds 1 MiB'}, 413)
            return
        body = {}
        if length:
            old_timeout = self.connection.gettimeout()
            try:
                self.connection.settimeout(10)
                raw = self.rfile.read(length)
                if len(raw) != length:
                    raise ValueError('incomplete body')
                body = json.loads(raw.decode('utf-8'))
                if not isinstance(body, dict):
                    raise ValueError('JSON object required')
            except (ValueError, UnicodeError):
                self._send_json({'error': 'valid JSON object required'}, 400)
                return
            except (TimeoutError, OSError):
                self._send_json({'error': 'request body timeout'}, 408)
                return
            finally:
                self.connection.settimeout(old_timeout)

        if is_login:
            # вход: бессрочная сессия админа (cookie на 10 лет)
            token = str(body.get("token") or "").strip()
            cfg = self.api.cfg
            candidates = []
            for a in (cfg.get("web_admins") or []):
                if isinstance(a, dict) and a.get("token"):
                    candidates.append((str(a.get("name") or "?"),
                                       str(a["token"]), "admin"))
            if cfg.get("web_token"):
                candidates.append(("admin", str(cfg["web_token"]), "admin"))
            for user in (cfg.get('web_users') or []):
                if isinstance(user, dict) and user.get('token'):
                    role = str(user.get('role', 'viewer'))
                    if role not in ('admin', 'operator', 'viewer'):
                        role = 'viewer'
                    candidates.append((str(user.get('name') or '?'),
                                       str(user['token']), role))
            for nm, tok, role in candidates:
                if token and hmac.compare_digest(token.encode("utf-8"),
                                                 tok.encode("utf-8")):
                    db = getattr(self.api.svc, 'db', None)
                    extra = {}
                    cookie_token = token
                    max_age = 315360000
                    if (cfg.get('auth') or {}).get('sessions_enabled') and db is not None:
                        access = secrets.token_urlsafe(32)
                        refresh = secrets.token_urlsafe(32)
                        issued = time.time()
                        csrf_token = secrets.token_urlsafe(32)
                        db.execute(
                            "INSERT INTO auth_sessions "
                            "(token, refresh_token, user, role, ip, expires_at, "
                            "refresh_expires_at, created_at, csrf_token) VALUES (?,?,?,?,?,?,?,?,?)",
                            (access, refresh, nm, role, ip,
                             issued + SESSION_ACCESS_SEC,
                             issued + SESSION_REFRESH_SEC, issued, csrf_token))
                        cookie_token = access
                        max_age = SESSION_ACCESS_SEC
                        extra = {"access_token": access, "refresh_token": refresh,
                                 "expires_at": issued + SESSION_ACCESS_SEC,
                                 "csrf_token": csrf_token}
                    self.send_response(200)
                    self.send_header("Content-Type",
                                     "application/json; charset=utf-8")
                    self.send_header(
                        "Set-Cookie",
                        _build_cookie(cfg, cookie_token, max_age,
                                      secure_override=bool((cfg.get("web_session") or {}).get("cookie_secure", False))))
                    self._sec()
                    payload = json.dumps({"ok": True, "user": nm, **extra},
                                         ensure_ascii=False).encode("utf-8")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    # успешный вход сбрасывает счётчик неудач для этого IP
                    _auth_clear(ip, getattr(self.api.svc, 'db', None))
                    return
            self._send_json({"ok": False, "error": "неверный токен"}, 401)
            # защита от брутфорса логина
            just_blocked = _auth_fail(ip, path, "LOGIN",
                                      getattr(self.api.svc, 'db', None))
            try:
                self.api.svc.push_alert(
                    "AUTH_FAIL",
                    f"Неудачный вход в /api/login с {ip}" +
                    (" — IP заблокирован на 10 мин" if just_blocked else ""),
                    "security", rate=120)
            except Exception:
                pass
            return

        handler_name = ROUTES_POST.get(name)
        if not handler_name:
            self._send_json({"error": "unknown endpoint"}, 404)
            return

        # RBAC: viewer (низкая роль) — только подтверждение алертов и алиасы
        ident = self._identity(qs)
        role = ident[1] if ident else "admin"
        operator_actions = {'alertsack', 'lanalias', 'devicemeta', 'incidentchange', 'incidentcreate'}
        if ident and (role == 'viewer' or (role == 'operator' and name not in operator_actions)):
            self._send_json({'error': 'forbidden: недостаточно прав для действия'}, 403)
            return

        self.api._cached_body = body
        ident2 = ("alertmanager", "receiver") if receiver_authorized else ident or ("admin", "admin")
        self.api._cached_actor = ident2[0]
        self.api._cached_role = ident2[1]
        self._user_role = ident2[1]
        try:
            result = getattr(self.api, handler_name)(qs)
            if isinstance(result, tuple):
                status_code, payload = result
            else:
                status_code, payload = 200, result
        except BrokenPipeError:
            return
        except JobCapacityError as e:
            status_code, payload = 503, {"error": str(e)}
        except (ValueError, TypeError, KeyError, IndexError) as e:
            # невалидный ввод от клиента — внятный 400, а не 500
            status_code, payload = 400, {"error": f"неверный запрос: {e}"}
        except Exception as e:
            logger.exception("POST /api/%s failed: %s", name, e)
            status_code, payload = 500, {'error': 'Внутренняя ошибка; проверьте журнал сервера'}
        # аудит всех мутаций (append-only) — ДО отправки ответа
        try:
            self.api.svc.db.execute(
                """CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    user TEXT, ip TEXT,
                    action TEXT NOT NULL,
                    status INTEGER,
                    details TEXT)""")
            details = json.dumps(redact_audit(body), ensure_ascii=False)[:400]
            self.api.svc.db.execute(
                """INSERT INTO audit_log
                   (timestamp, user, ip, action, status, details)
                   VALUES (?,?,?,?,?,?)""",
                (DatabaseManager.now_utc().isoformat(), self.api._cached_actor, ip, name,
                 status_code, details))
        except Exception:
            pass
        if is_logout:
            self._send_json(payload, status_code,
                            extra_headers={"Set-Cookie": _build_cookie(self.api.cfg, "", 0)})
        else:
            self._send_json(payload, status_code)


def build_server(service: MonitorService, config, backup: BackupManager,
                 host="127.0.0.1", port=8770):
    api = Api(service, config, backup)
    bound_handler = type("BoundHandler", (Handler,), {"api": api})
    httpd = ThreadingHTTPServer((host, port), bound_handler)
    httpd.daemon_threads = True
    return httpd


def setup_logging():
    """Ротация: logs/netpulse.log, 10 МиБ × 5 и консоль."""
    os.makedirs("logs", exist_ok=True)
    handler = logging.handlers.RotatingFileHandler(
        os.path.join("logs", "netpulse.log"),
        maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8")
    console = logging.StreamHandler()
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        handlers=[handler, console])


def run(config):
    service = MonitorService(config)
    backup_mgr = BackupManager(config)
    port = int(config.get("web_port", 8770))
    host = str(config.get("web_host") or "127.0.0.1").strip()

    # --- предохранитель: наружу наружу — только с токеном ---
    loopback = host in ("127.0.0.1", "localhost", "::1", "")
    if not loopback and (not config.get("web_auth_enabled")
                         or not config.get("web_token")):
        config["web_auth_enabled"] = True
        if not config.get("web_token"):
            config["web_token"] = uuid.uuid4().hex
        try:
            from .config import save_config
            save_config(config)
        except Exception:
            pass
        logger.info("[netpulse] ВНИМАНИЕ: веб-интерфейс открыт в локальную сеть — "
              "авторизация включена принудительно, токен сгенерирован "
              "(config.json -> web_token)")

    service.start()
    if config.get("backup", {}).get("enabled"):
        backup_mgr.start()

    httpd = build_server(service, config, backup_mgr, host=host, port=port)

    tls = config.get("web_tls") or {}
    if tls.get("enabled"):
        import ssl
        cert, key = tls.get("cert") or "", tls.get("key") or ""
        if cert and key and os.path.exists(cert) and os.path.exists(key):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
            scheme = "https"
            logger.info(f"[netpulse] HTTPS включён ({cert})")
        else:
            scheme = "http"
            logger.warning("[netpulse] TLS: файлы сертификатов не найдены — "
                  "работает HTTP. Сгенерируйте: tools\\make_cert.ps1")
    else:
        scheme = "http"

    if loopback:
        url = f"{scheme}://127.0.0.1:{port}"
    else:
        ips = []
        try:
            import socket as _s
            for addrs in psutil.net_if_addrs().values():
                for a in addrs:
                    if a.family == _s.AF_INET and not a.address.startswith("127."):
                        ips.append(a.address)
        except Exception:
            pass
        url = " | ".join(f"{scheme}://{ip}:{port}" for ip in ips) or \
              f"{scheme}://{host}:{port}"
        logger.info("[netpulse] доступ из локальной сети (нужен токен): %s", url)
        logger.info("[netpulse] правило firewall (если попросит админ):")
        logger.info(f'  netsh advfirewall firewall add rule name="NetPulse" '
              f'dir=in action=allow protocol=TCP localport={port}')
    logger.info(f"[netpulse] дашборд: {url}")

    def _open():
        try:
            webbrowser_open(url)
        except Exception:
            pass
    if os.environ.get('NETPULSE_NO_BROWSER') != '1':
        threading.Timer(0.9, _open).start()

    try:
        httpd.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        logger.info("\n[netpulse] остановка...")
    finally:
        httpd.server_close()
        backup_mgr.stop()
        service.stop()


def webbrowser_open(url):
    import webbrowser
    webbrowser.open(url)
