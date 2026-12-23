"""
Конфигурация NetPulse (config.json, глубокое слияние с дефолтами)
"""

import json
import copy
import os
import uuid
import tempfile
from datetime import datetime

from core.secrets import encrypt_config, decrypt_config
import logging

logger = logging.getLogger(__name__)
CONFIG_FILE = "config.json"

DEFAULTS = {
    "mikrotik": {"enabled": False, "poll_interval_sec": 30, "devices": []},
    "metrics": {"token_env": "NP_METRICS_TOKEN"},
    "alertmanager": {"token_env": "NP_ALERTMANAGER_TOKEN"},
    "web_port": 8770,
    "web_host": "127.0.0.1",
    "web_auth_enabled": False,
    "web_token": "",
    "web_admins": [],
    "theme": "dark",
    "ping_interval_sec": 1,
    "db_cleanup_days": 30,
    "ping_target": "8.8.8.8",
    "quality": {
        "good_ping_ms": 50,
        "warn_ping_ms": 120,
        "max_jitter_ms": 15,
        "max_loss_pct": 2,
        "profiles": {}   # пороговые профили по группам: {router: {...}, server: {...}}
    },
    "quota": {
        "daily_mb": 0,      # 0 = без лимита
        "monthly_gb": 0,
        "warn_pct": 80
    },
    "ai": {
        "enabled": True,
        "anomaly_threshold": 0.6,
        "training_interval": 300,
        "features": ["speed", "bytes_in", "bytes_out", "ping_ms", "jitter"]
    },
    "security": {
        "suspicious_ports": [4444, 1337, 31337, 6667, 4443, 8080, 8888, 3389, 5900, 22, 23],
        "scan_detection_threshold": 15   # разных портов с одного IP за окно -> IDS алерт
    },
    "ids": {
        "enabled": True,
        "window_sec": 120,
        "whitelist": []
    },
    "infra": {
        "community": "public"
    },
    "lan": {
        "auto_scan_min": 10,
        "trusted_macs": []    # доверенные MAC: новые устройства из них — не алерт
    },
    "diagnostics": {
        "trace_targets": ["8.8.8.8", "1.1.1.1", "77.88.8.8"],
        "resolve_hosts": ["google.com", "youtube.com", "vk.com", "github.com", "wikipedia.org"]
    },
    "mtr": {
        "target": "8.8.8.8",
        "max_hops": 12,
        "cycle_sec": 10,
        "pings_per_hop": 2,
        "targets": [],        # веер целей для ротации (если пусто — только target)
        "rotate_sec": 600     # период смены цели при веере
    },
    "speedtest": {
        "url_down": "https://speed.cloudflare.com/__down?bytes={bytes}",
        "url_up": "https://speed.cloudflare.com/__up",
        "bytes": 8000000,
        "timeout_sec": 20
    },
    "webhook": {
        "enabled": False,
        "url": ""
    },
    "healing": {
        "enabled": False,
        "rules": []
    },
    "email": {
        "enabled": False,
        "smtp_host": "",
        "smtp_port": 25,
        "use_tls": True,
        "user": "",
        "password": "",
        "from": "netpulse@localhost",
        "to": ""
    },
    "telegram": {
        "enabled": False,
        "token": "",
        "chat_id": ""
    },
    "backup": {
        "enabled": False,
        "time": "03:00",
        "keep": 7,
        "dir": "C:\\Backups"
    },
    "ip_allowlist": {
        "enabled": False,
        "networks": ["192.168.1.0/24", "127.0.0.0/8"]
    },
    "journal": {
        "default_minutes": 0
    },
    "watchdog": {
        "enabled": False,
        "interval_min": 15,
        "timeout_sec": 25,
        "hosts": ["auto"],
        "disk_free_pct": 10,
        "ram_free_mb": 500,
        "event_ids": [41, 6008, 7, 153, 7031, 7034],
        "event_hours": 24,
        "offline_after_polls": 3
    },
    "runbooks": {
        "enabled": True
    },
    "backupwatch": {
        "enabled": False,
        "drill_reminder": True,
        "resources": []
    },
    "planner": {
        "enabled": False,
        "tasks": []
    },
    "web_users": [],          # RBAC: [{name, token, role: admin|viewer}]
    "proxmox": {
        "enabled": False,
        "host": "",
        "port": 8006,
        "verify_tls": False,
        "token_id": "",
        "token_secret": ""
    },
    "report": {
        "weekly": {
            "enabled": False,
            "day": "mon",     # day of week для авто-отчёта
            "time": "08:00",
            "to_email": ""
        }
    },
    "geo": {
        "enabled": False      # резолв стран для публичных IP (постраны для карты атак)
    },
    "cve": {
        "enabled": False      # онлайн-CVE-проверка для инвентаря ПО
    },
    "escalate": {
        "enabled": False,
        "unack_min": 30       # непрочитанный алерт дольше -> повторное уведомление
    },
    "web_tls": {
        "enabled": False,
        "cert": "netpulse/certs/cert.pem",
        "key": "netpulse/certs/key.pem"
    },
    "web_session": {
        "cookie_secure": False,      # True только за TLS/TLS-terminating reverse proxy
        "cookie_samesite": "Lax",    # Lax = баланс безопасности и совместимости
        "cookie_http_only": True,    # JS не читает сессионную куку
        "cookie_path": "/",
        "cookie_name": "np_session",
        "csrf_enabled": True,        # требовать X-CSRF-Token для мутирующих запросов через сессию
    }
}


def _validate(cfg):
    """Мягкая валидация критичных полей: ошибка -> значение из DEFAULTS."""
    def reset(path):
        keys = path.split(".")
        node, src = cfg, DEFAULTS
        for k in keys[:-1]:
            node = node.setdefault(k, {})
            src = src.get(k, {})
        last = keys[-1]
        if last in src:
            node[last] = copy.deepcopy(src[last])
            print(f"[config] {path}: некорректное значение — использую default")

    def num_ok(v):
        return isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0

    if not num_ok(cfg.get("web_port")) or not (1 <= cfg["web_port"] <= 65535):
        reset("web_port")
    if not isinstance(cfg.get("web_host"), str):
        reset("web_host")
    numeric = {
        "watchdog": ("interval_min", "timeout_sec", "disk_free_pct",
                     "ram_free_mb", "event_hours", "offline_after_polls"),
        "mtr": ("max_hops", "cycle_sec", "pings_per_hop", "rotate_sec"),
        "quota": ("warn_pct",),
        "lan": ("auto_scan_min",),
        "escalate": ("unack_min",),
        "ping_interval_sec": (),
        "db_cleanup_days": (),
    }
    for name, keys in numeric.items():
        if keys:
            sec = cfg.get(name)
            if not isinstance(sec, dict):
                cfg[name] = copy.deepcopy(DEFAULTS.get(name, {}))
                print(f"[config] {name}: секция восстановлена")
                continue
            for k in keys:
                if not num_ok(sec.get(k)):
                    reset(f"{name}.{k}")
        else:
            if not num_ok(cfg.get(name)):
                reset(name)
    return cfg


ENV_FILE_ENV = "NETPULSE_ENV_FILE"


def env_file_paths(path=CONFIG_FILE):
    """Файлы окружения в том же порядке, что и у лаунчера.

    Явный ``NETPULSE_ENV_FILE`` (удобно для служб и тестов), затем ``.env``
    рядом с конфигом, затем пользовательский
    ``~/.config/netpulse/netpulse.env``. Отсутствующие файлы пропускаются.
    """
    candidates = []
    explicit = os.environ.get(ENV_FILE_ENV)
    if explicit:
        candidates.append(explicit)
    candidates.append(os.path.join(os.path.dirname(path) or ".", ".env"))
    candidates.append(os.path.join(os.path.expanduser("~"), ".config",
                                    "netpulse", "netpulse.env"))
    return candidates


def load_env_files(path=CONFIG_FILE):
    """Загрузить ``KEY=VALUE`` в ``os.environ``, не перетирая заданные.

    Лаунчер читает ``netpulse.env`` через shell, а прямой запуск
    ``python -m netpulse`` и ``--check`` — нет. Без этого ``--check``
    не видел, например, ``password_env`` для MikroTik, и исправная
    установка получала ложный «mikrotik: fail».

    Возвращает список реально прочитанных файлов. Уже существующие
    переменные окружения имеют приоритет над файлами.
    """
    loaded = []
    for candidate in env_file_paths(path):
        if not candidate or not os.path.isfile(candidate):
            continue
        try:
            with open(candidate, "r", encoding="utf-8-sig") as f:
                for raw in f:
                    line = raw.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    if line.startswith("export "):
                        line = line[7:].lstrip()
                    key, _, value = line.partition("=")
                    key = key.strip()
                    if not key:
                        continue
                    value = value.strip()
                    if (len(value) >= 2 and value[0] == value[-1]
                            and value[0] in "\"'"):
                        value = value[1:-1]
                    os.environ.setdefault(key, value)
            loaded.append(candidate)
        except OSError:
            continue
    return loaded


def _env_key_map(node=None, prefix=""):
    """NETPULSE_WEB_PORT -> 'web_port', NETPULSE_EMAIL_SMTP_HOST -> 'email.smtp.host'."""
    node = DEFAULTS if node is None else node
    out = {}
    for key, value in node.items():
        path = f"{prefix}.{key}" if prefix else key
        env_key = "NETPULSE_" + path.upper().replace(".", "_").replace("-", "_")
        if isinstance(value, dict):
            out.update(_env_key_map(value, path))
        # При коллизии (например web.port и web_port) предпочитаем короткий путь.
        if env_key not in out or len(path) < len(out[env_key]):
            out[env_key] = path
    return out


def _env_value(raw):
    try:
        value = json.loads(raw)
        if value is None and raw.strip().lower() != "null":
            return raw
        return value
    except Exception:
        return raw


def _env_overrides(path=CONFIG_FILE):
    """Сбор NETPULSE_* из окружения и .env-файла рядом с конфигом.
    Имена соответствуют путям в DEFAULTS: NETPULSE_WEB_PORT,
    NETPULSE_EMAIL_SMTP_HOST и т.п."""
    raw = {}
    env_file = os.path.join(os.path.dirname(path) or ".", ".env")
    if os.path.exists(env_file):
        try:
            with open(env_file, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, _, v = line.partition("=")
                    raw[k.strip()] = v.strip()
        except Exception as e:
            print(f"[config] .env: {e}")
    for k, v in dict(os.environ).items():
        raw.setdefault(k, v)
    out = {}
    key_map = _env_key_map()
    for k, v in raw.items():
        env_key = k.upper() if k.startswith("NETPULSE_") else ""
        path = key_map.get(env_key)
        if not path:
            # NETPULSE_NO_BROWSER, NETPULSE_CLUSTER_* и т.п. — не ключи конфига.
            continue
        parts = path.split(".")
        node = out
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = _env_value(v)
    return out


def load_config(path=CONFIG_FILE):
    load_env_files(path)   # netpulse.env/.env -> os.environ (пароли, CA и т.п.)
    cfg = copy.deepcopy(DEFAULTS)
    try:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                saved = json.load(f)
            _deep_merge(cfg, saved)
    except Exception as e:
        print(f"[config] ошибка загрузки: {e}")

    _deep_merge(cfg, _env_overrides(path))   # env/.env поверх config.json

    # Устаревший раздел P2P больше не используется; не переносим его в новый
    # config.json при сохранении (там мог остаться plaintext-секрет).
    cfg.pop("p2p", None)

    cfg = decrypt_config(cfg)   # dpapi: -> plaintext (в памяти только)
    cfg = _validate(cfg)

    if cfg.get("web_auth_enabled") and not cfg.get("web_token"):
        cfg["web_token"] = uuid.uuid4().hex
        save_config(cfg, path)
    return cfg


def _backup_config(path=CONFIG_FILE, keep=10):
    """Копия текущего конфига в backups/config/ перед перезаписью."""
    try:
        if not os.path.exists(path):
            return
        bdir = os.path.join("backups", "config")
        os.makedirs(bdir, exist_ok=True)
        ts = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        import shutil
        shutil.copy2(path, os.path.join(bdir, f"config.backup_{ts}.json"))
        old = sorted(f for f in os.listdir(bdir)
                     if f.startswith("config.backup_"))
        for f in old[:-keep]:
            os.remove(os.path.join(bdir, f))
    except Exception as e:
        print(f"[config] бэкап не создан: {e}")


def save_config(cfg, path=CONFIG_FILE):
    try:
        _backup_config(path)
        stored = encrypt_config(copy.deepcopy(cfg))   # секреты -> dpapi:
        directory = os.path.dirname(os.path.abspath(path))
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=directory,
                    prefix='.netpulse-config-', suffix='.tmp', delete=False) as f:
                temporary = f.name
                json.dump(stored, f, ensure_ascii=False, indent=2)
                f.flush()
                os.fsync(f.fileno())
            if os.path.exists(path):
                os.chmod(temporary, os.stat(path).st_mode & 0o777)
            os.replace(temporary, path)
        finally:
            if temporary and os.path.exists(temporary):
                os.unlink(temporary)
        return True
    except Exception as e:
        logger.error(f"[config] ошибка сохранения: {e}")
        return False


def merge_updates(cfg, updates):
    _deep_merge(cfg, updates or {})
    return cfg


def _deep_merge(base, extra):
    for k, v in (extra or {}).items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _deep_merge(base[k], v)
        else:
            base[k] = v
