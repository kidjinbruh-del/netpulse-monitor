"""
Инфраструктура: роутеры, коммутаторы, серверы.

SNMP v2c GET на чистом stdlib (BER-кодирование вручную) — sysName, sysDescr,
sysUpTime, sysContact, sysLocation, ifNumber. Классификация устройств:
шлюз по умолчанию -> router; SNMP ответил -> switch/router/infra;
WinRM отвечает -> pc (ставит сторож).
"""

import asyncio
import json
import logging
import warnings

# SNMPv3 опционален: SNMPv2c работает на stdlib. Официальный пакет pysnmp 7.x
# использует asyncio-hlapi; старый pysnmp-lextudio 6.x поддерживается как fallback,
# а его предупреждение о deprecated подавляется только на время импорта.
try:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        from pysnmp.hlapi import asyncio as _pysnmp_asyncio
    CommunityData = _pysnmp_asyncio.CommunityData
    ContextData = _pysnmp_asyncio.ContextData
    ObjectIdentity = _pysnmp_asyncio.ObjectIdentity
    ObjectType = _pysnmp_asyncio.ObjectType
    SnmpEngine = _pysnmp_asyncio.SnmpEngine
    UdpTransportTarget = _pysnmp_asyncio.UdpTransportTarget
    UsmUserData = _pysnmp_asyncio.UsmUserData
    usmHMACSHAAuthProtocol = _pysnmp_asyncio.usmHMACSHAAuthProtocol
    usmAesCfb128Protocol = _pysnmp_asyncio.usmAesCfb128Protocol
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        getCmd = getattr(_pysnmp_asyncio, "get_cmd", None) or _pysnmp_asyncio.getCmd
except Exception:
    CommunityData = ContextData = ObjectIdentity = ObjectType = SnmpEngine = None
    UdpTransportTarget = UsmUserData = getCmd = None
    usmHMACSHAAuthProtocol = usmAesCfb128Protocol = None


def snmp_get_v3(ip, username, auth_key=None, priv_key=None,
                 auth_protocol="sha", priv_protocol="aes", timeout=2.0):
    """SNMPv3 USM: auth/priv опциональны. Возвращает (oid, value) или (None, error)."""
    if getCmd is None or UsmUserData is None or SnmpEngine is None:
        raise RuntimeError("pysnmp is not installed")
    auth = usmHMACSHAAuthProtocol if auth_protocol.lower() == "sha" else None
    priv = usmAesCfb128Protocol if priv_key else None

    async def query():
        user = UsmUserData(username, auth_key, priv_key,
                           authProtocol=auth, privProtocol=priv)
        engine = SnmpEngine()
        create = getattr(UdpTransportTarget, "create", None)
        if create is not None:
            transport = await create((ip, 161), timeout=timeout)
        else:
            transport = UdpTransportTarget((ip, 161), timeout=timeout)
        return await getCmd(engine, user, transport, ContextData(),
                            ObjectType(ObjectIdentity("1.3.6.1.2.1.1.5.0")))

    try:
        error_indication, error_status, error_index, var_binds = asyncio.run(query())
    except Exception as error:
        return None, str(error)
    if error_indication:
        return None, str(error_indication)
    if error_status:
        return None, str(error_status.prettyPrint())
    oid, value = var_binds[0]
    return oid.prettyPrint(), value.prettyPrint()
import re
import socket
import subprocess
import sys
import time
from datetime import datetime

logger = logging.getLogger(__name__)

# OID'ы MIB-2 system
OIDS = {
    "1.3.6.1.2.1.1.1.0": "sysDescr",
    "1.3.6.1.2.1.1.2.0": "sysObjectID",
    "1.3.6.1.2.1.1.3.0": "sysUpTime",
    "1.3.6.1.2.1.1.4.0": "sysContact",
    "1.3.6.1.2.1.1.5.0": "sysName",
    "1.3.6.1.2.1.1.6.0": "sysLocation",
    "1.3.6.1.2.1.2.1.0": "ifNumber",
}


# ---------- BER: кодирование ----------

def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    out = b""
    while n:
        out = bytes([n & 0x7F]) + out
        n >>= 7
    return bytes([0x80 | len(out)]) + out


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _len(len(content)) + content


def _int_enc(v: int) -> bytes:
    out = b""
    while True:
        out = bytes([v & 0xFF]) + out
        v >>= 8
        if v == 0:
            break
    if out and out[0] & 0x80:
        out = b"\x00" + out
    return _tlv(0x02, out)


def _oid_enc(oid: str) -> bytes:
    parts = [int(x) for x in oid.strip().split(".")]
    first = 40 * parts[0] + parts[1]
    rest = bytes([first])
    for p in parts[2:]:
        if p < 0x80:
            rest += bytes([p])
        else:
            chunk = b""
            while p:
                chunk = bytes([(p & 0x7F) | 0x80]) + chunk
                p >>= 7
            rest += chunk[:-1] + bytes([chunk[-1] & 0x7F])
    return _tlv(0x06, rest)


def _octet(s: str) -> bytes:
    return _tlv(0x04, s.encode("utf-8", "replace"))


# ---------- BER: разбор ----------

def _tlv_parse(buf: bytes, pos: int):
    tag = buf[pos]
    ln = buf[pos + 1]
    hlen = 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[pos + 2:pos + 2 + n], "big")
        hlen = 2 + n
    content = buf[pos + hlen:pos + hlen + ln]
    return tag, content, pos + hlen + ln


def _oid_dec(content: bytes) -> str:
    if not content:
        return "?"
    b0 = content[0]
    parts = [b0 // 40, b0 % 40]
    v = 0
    for b in content[1:]:
        v = (v << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(v)
            v = 0
    return ".".join(str(x) for x in parts)


def _val_convert(tag: int, raw: bytes):
    if tag == 0x04 or tag == 0x16:
        return raw.decode("utf-8", "replace").strip()
    if tag in (0x02, 0x41, 0x43, 0x46, 0x47, 0x48):
        v = 0
        for b in raw:
            v = (v << 8) | b
        return v
    if tag == 0x05:
        return ""
    return raw.hex()


def snmp_get(ip: str, community: str = "public", timeout: float = 2.0):
    """SNMP v2c GET по системным OID'ам. Возврат: {sysName: ..., ...} или None."""
    req_id = int(time.time()) & 0x7FFFFFFF
    varbinds = b"".join(_tlv(0x30, _oid_enc(oid) + _tlv(0x05, b""))
                        for oid in OIDS)
    pdu = _tlv(0xA0, _int_enc(req_id) + _int_enc(0) + _int_enc(0)
               + _tlv(0x30, varbinds))
    packet = _tlv(0x30, _int_enc(1) + _octet(community) + pdu)

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(packet, (ip, 161))
        data, _ = s.recvfrom(4096)
    except (socket.timeout, OSError):
        return None
    finally:
        s.close()
    return parse_snmp_response(data)


def parse_snmp_response(data: bytes):
    try:
        _, outer, _ = _tlv_parse(data, 0)
        pos = 0
        _, c1, pos = _tlv_parse(outer, pos)      # version
        _, c2, pos = _tlv_parse(outer, pos)      # community
        ptag, pdu_c, _ = _tlv_parse(outer, pos)  # response PDU
        if ptag != 0xA2:
            return None
        p = 0
        _, p, p = _tlv_parse(pdu_c, p)           # request-id
        _, err, p = _tlv_parse(pdu_c, p)         # error-status
        errv = int.from_bytes(err, "big") if err else 0
        _, _, p = _tlv_parse(pdu_c, p)           # error-index
        vtag, vblist, _ = _tlv_parse(pdu_c, p)   # varbind list
        if vtag != 0x30:
            return None
        out, q = {}, 0
        while q < len(vblist):
            tag1, c1, q = _tlv_parse(vblist, q)
            if tag1 != 0x30:
                break
            _, oid_c, q2 = _tlv_parse(c1, 0)
            vtag, vraw, _ = _tlv_parse(c1, q2)
            oid = _oid_dec(oid_c)
            if oid in OIDS:
                out[OIDS[oid]] = _val_convert(vtag, vraw)
        if errv:
            out["_error"] = f"SNMP errstatus {errv}"
        return out or None
    except Exception as e:
        logger.debug("SNMP parse error: %s", e)
        return None


def ping(ip: str, timeout_ms=800) -> bool:
    cmd = (["ping", "-n", "1", "-w", str(timeout_ms), ip] if sys.platform == "win32"
           else ["ping", "-c", "1", "-W", "1", ip])
    flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=3,
                           creationflags=flags)
        return r.returncode == 0
    except Exception:
        return False


def _ping_ms(ip: str, timeout_ms=800):
    """Замер латентности (миллисекунды) или None."""
    cmd = (["ping", "-n", "1", "-w", str(timeout_ms), ip] if sys.platform == "win32"
           else ["ping", "-c", "1", "-W", "1", ip])
    flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=3,
                           creationflags=flags)
        out = r.stdout.decode("utf-8", "replace")
        m = re.search(r"[=<]\s*(\d+(?:[.,]\d+)?)\s*(?:мс|ms)", out, re.IGNORECASE)
        return float(m.group(1).replace(",", ".")) if m else None
    except Exception:
        return None


# ---------- модуль ----------

def _now_iso():
    return datetime.now().isoformat()


class Infra:
    def __init__(self, service):
        self.svc = service
        self._ensure()
        self._gw_cache = (None, 0.0)

    def _ensure(self):
        cols = [r["name"] for r in (self.svc.db.execute(
            "PRAGMA table_info(hosts)", fetch=True) or [])]
        if not cols:
            return
        for col, typ in (("dtype", "TEXT"), ("dtype_manual", "INTEGER"),
                         ("sys_name", "TEXT"), ("sys_descr", "TEXT"),
                         ("uptime_h", "REAL"), ("snmp_at", "TEXT")):
            if col not in cols:
                self.svc.db.execute(f"ALTER TABLE hosts ADD COLUMN {col} {typ}")
        self.svc.db.execute(
            """CREATE TABLE IF NOT EXISTS infra_snaps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                host_id INTEGER NOT NULL,
                snapshot TEXT NOT NULL)""")
        self.svc.db.execute(
            "CREATE INDEX IF NOT EXISTS idx_snaps_host ON infra_snaps(host_id)")

    # ---------- снапшоты и diff ----------

    def save_snapshot(self, host_id):
        """Снэпшот SNMP-состояния устройства (для истории изменений)."""
        row = self.svc.db.execute(
            "SELECT name, ip, dtype, sys_name, sys_descr, uptime_h FROM hosts "
            "WHERE id = ?", (host_id,), fetch=True)
        if not row:
            return
        snap = json.dumps(dict(row[0]), ensure_ascii=False,
                          sort_keys=True).encode("utf-8")
        self.svc.db.execute(
            """INSERT INTO infra_snaps (timestamp, host_id, snapshot)
               VALUES (?,?,?)""",
            (_now_iso(), host_id, snap.decode("utf-8")))

    def snap_diff(self, host_id, limit=2):
        """Сравнение двух последних снэпшотов: что изменилось."""
        rows = self.svc.db.execute(
            """SELECT timestamp, snapshot FROM infra_snaps
               WHERE host_id = ? ORDER BY id DESC LIMIT ?""",
            (host_id, max(2, int(limit))), fetch=True) or []
        if len(rows) < 2:
            return {"diff": [], "note": "нужно минимум 2 снэпшота"}
        new = json.loads(rows[0]["snapshot"])
        old = json.loads(rows[1]["snapshot"])
        changes = []
        for k in sorted(set(new) | set(old)):
            if new.get(k) != old.get(k):
                changes.append({"field": k, "old": old.get(k),
                                "new": new.get(k)})
        return {"diff": changes,
                "compared": [rows[1]["timestamp"], rows[0]["timestamp"]]}

    def auto_diff(self, host_id, name="", ip=""):
        """Авто-сравнение последних двух снапшотов; при расхождении — алерт."""
        try:
            d = self.snap_diff(host_id, 2)
        except Exception as e:
            logger.debug("auto_diff %s: %s", host_id, e)
            return
        diff = d.get("diff") or []
        if not diff:
            return
        interesting = [c for c in diff if c["field"] in
                       ("sys_name", "sys_descr", "dtype", "uptime_h")]
        if not interesting:
            return
        # uptime_h стал значительно меньше прошлого -> перезагрузка устройства
        changed = ", ".join(
            f"{c['field']}: {c['old']} -> {c['new']}" for c in interesting[:4])
        self.svc.push_alert(
            "INFRA_DIFF",
            f"Конфигурация изменилась: {name or ip} — {changed}",
            "infra", rate=600)

    def snapshots_list(self, host_id):
        return self.svc.db.execute(
            """SELECT timestamp, snapshot FROM infra_snaps
               WHERE host_id = ? ORDER BY id DESC LIMIT 50""",
            (host_id,), fetch=True) or []

    # ---------- шлюз ----------

    def gateway_ip(self):
        ts, gw = self._gw_cache
        if gw and time.time() - ts < 600:
            return gw
        best = None  # (metric, ip)
        try:
            flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
            r = subprocess.run(["route", "print", "0.0.0.0"], capture_output=True,
                               timeout=6, creationflags=flags)
            from core.utils import decode_process_output
            txt = decode_process_output(r.stdout or b"")
            # 0.0.0.0  0.0.0.0  <шлюз>  <интерфейс>  <метрика> — берём минимум
            for m in re.finditer(
                    r"0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+"
                    r"(\d+\.\d+\.\d+\.\d+)\s+(\d+)", txt):
                metric = int(m.group(3))
                if best is None or metric < best[0]:
                    best = (metric, m.group(1))
        except Exception as e:
            logger.debug("gateway: %s", e)
        gw = best[1] if best else None
        self._gw_cache = (time.time(), gw)
        return gw

    # ---------- классификация ----------

    def classify(self, ip, snmp_info=None, winrm_ok=None):
        if ip and ip == self.gateway_ip():
            return "router"
        if snmp_info:
            descr = (str(snmp_info.get("sysDescr", "")) + " "
                     + str(snmp_info.get("sysName", ""))).lower()
            if "switch" in descr or "catalyst" in descr or "procurve" in descr:
                return "switch"
            if any(k in descr for k in ("router", "mikrotik", "ios ", "juniper")):
                return "router"
            return "infra"
        if winrm_ok:
            return "pc"
        return None

    def set_dtype(self, host_id, dtype, manual=True):
        allowed = {"router", "switch", "server", "pc", "infra", "host", "unknown"}
        if dtype not in allowed:
            return {"ok": False, "error": "тип: " + ", ".join(sorted(allowed))}
        self.svc.db.execute(
            "UPDATE hosts SET dtype = ?, dtype_manual = ? WHERE id = ?",
            (dtype, 1 if manual else 0, host_id))
        return {"ok": True}

    # ---------- опрос ----------

    def scan_infra(self, community=None):
        community = (community or (self.svc.cfg.get("infra") or {})
                     .get("community") or "public")
        hosts = self.svc.inventory.list_hosts()
        results = []
        for h in hosts:
            ip = (h.get("ip") or "").strip()
            if not ip or ip.startswith("127."):
                continue
            hid = h["id"]
            alive = ping(ip)
            snmp = snmp_get(ip, community) if alive else None
            upd = {"online": 1 if alive else 0, "snmp_at": _now_iso()}
            if alive:
                upd["last_seen"] = _now_iso()
            if snmp:
                up = snmp.get("sysUpTime")
                upd.update({
                    "sys_name": str(snmp.get("sysName") or "")[:80],
                    "sys_descr": str(snmp.get("sysDescr") or "")[:200],
                    "uptime_h": round(up / 360000.0, 1) if isinstance(up, int) else None,
                })
            # профиль порогов для типа устройства: алерт при превышении пинга
            if alive and h.get("dtype"):
                try:
                    prof = self.svc.profile_thresholds(h["dtype"])
                    if prof:
                        ms = _ping_ms(ip)
                        if ms is not None and ms > prof["ping_high"]:
                            self.svc.push_alert(
                                "PROFILE_LIMIT",
                                f"{h.get('name') or ip}: пинг {ms:.0f}мс больше "
                                f"профиля {h['dtype']} "
                                f"({prof['ping_high']:.0f}мс)", "infra", rate=1800)
                except Exception:
                    pass
            if not h.get("dtype_manual"):
                dtype = self.classify(ip, snmp, winrm_ok=None)
                if dtype:
                    upd["dtype"] = dtype
            if snmp:
                try:
                    self.save_snapshot(hid)
                    self.auto_diff(hid, h.get("name"), ip)
                except Exception as e:
                    logger.debug("снэпшот %s: %s", ip, e)
            sets = ", ".join(f"{k} = ?" for k in upd)
            self.svc.db.execute(f"UPDATE hosts SET {sets} WHERE id = ?",
                                (*upd.values(), hid))
            results.append({"host": h.get("name"), "ip": ip,
                            "alive": alive, "snmp": bool(snmp),
                            "sys_name": upd.get("sys_name"),
                            "uptime_h": upd.get("uptime_h")})
        try:
            self.svc.push_alert(
                "INFRA_SCAN",
                f"Опрос инфраструктуры: {sum(1 for r in results if r['alive'])}"
                f"/{len(results)} живы, SNMP ответили: "
                f"{sum(1 for r in results if r['snmp'])}", "infra", rate=300)
        except Exception:
            pass
        return {"ok": True, "devices": results}

    def device_list(self):
        return self.svc.db.execute(
            """SELECT h.id, h.name, h.ip, h.dtype, h.online, h.health_score,
                      h.sys_name, h.sys_descr, h.uptime_h, h.snmp_at, h.os, h.last_seen,
                      (SELECT vendor FROM lan_devices
                       WHERE ip = h.ip AND vendor != '' LIMIT 1) AS vendor
               FROM hosts h
               ORDER BY CASE h.dtype WHEN 'router' THEN 0 WHEN 'switch' THEN 1
                                     WHEN 'server' THEN 2 ELSE 3 END, h.name""",
            fetch=True) or []

    def _wl_match(self, rules, **fields):
        for r in rules or []:
            if not isinstance(r, dict):
                continue
            ok = True
            for k, v in fields.items():
                rv = r.get(k)
                if rv and str(rv).lower() not in str(v).lower():
                    ok = False
                    break
            if ok and any(r.get(k) for k in fields):
                return True
        return False

    def whitelist_match_hidden(self, path):
        wl = (self.svc.cfg.get("ids", {}).get("whitelist") or [])
        return self._wl_match(wl, path=path)
