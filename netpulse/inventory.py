"""
Инвентарь парка: карточки машин, события и расчёт «кармы» (health-score).
Карта = 100 минус штраф за события за окно 90 дней с затуханием по возрасту.
"""

import logging
from datetime import datetime

from core import DatabaseManager

logger = logging.getLogger(__name__)

SEVERITY_WEIGHT = {"CRITICAL": 8, "HIGH": 4, "MEDIUM": 2, "LOW": 1}
WINDOW_DAYS = 90


def _now_iso():
    return DatabaseManager.now_utc().isoformat()


class Inventory:
    def __init__(self, service):
        self.svc = service
        self.svc.db.execute(
            """CREATE TABLE IF NOT EXISTS karma_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                host_id INTEGER NOT NULL,
                score INTEGER)""")
        self.svc.db.execute(
            "CREATE INDEX IF NOT EXISTS idx_karma_host ON karma_history(host_id)")
        # миграция старых баз: железо в карточке машины
        cols = [r["name"] for r in (self.svc.db.execute(
            "PRAGMA table_info(hosts)", fetch=True) or [])]
        if cols:
            if "cpu" not in cols:
                self.svc.db.execute("ALTER TABLE hosts ADD COLUMN cpu TEXT")
            if "ram_gb" not in cols:
                self.svc.db.execute("ALTER TABLE hosts ADD COLUMN ram_gb REAL")

    # ---------- машины ----------

    def upsert_host(self, name, ip="", os_info=""):
        name = str(name or "").strip()
        if not name:
            return None
        db = self.svc.db
        now = _now_iso()
        try:
            with db.connection() as conn:
                cur = conn.execute(
                    """INSERT INTO hosts (name, ip, os, first_seen, last_seen,
                                          updated_at)
                       VALUES (?,?,?,?,?,?)
                       ON CONFLICT(name) DO UPDATE SET
                           last_seen = excluded.last_seen,
                           updated_at = excluded.updated_at,
                           ip = CASE WHEN excluded.ip <> '' THEN excluded.ip
                                     ELSE hosts.ip END,
                           os = CASE WHEN excluded.os <> '' THEN excluded.os
                                     ELSE hosts.os END
                       RETURNING id""",
                    (name, ip, os_info, now, now, now))
                row = cur.fetchone()   # RETURNING: дочитать до commit
                conn.commit()
                return row[0] if row else None
        except Exception as e:
            logger.warning("upsert_host %s: %s", name, e)
            return None

    def resolve_host_id(self, name_or_ip):
        key = str(name_or_ip or "").strip()
        if not key:
            return None
        row = self.svc.db.execute(
            "SELECT id FROM hosts WHERE name = ? OR ip = ?",
            (key, key), fetch=True)
        if row:
            return row[0]["id"]
        return self.upsert_host(key)

    def mark_online(self, host_id, online):
        self.svc.db.execute(
            "UPDATE hosts SET online = ?, updated_at = ? WHERE id = ?",
            (1 if online else 0, _now_iso(), host_id))

    def list_hosts(self):
        return self.svc.db.execute(
            """SELECT id, name, ip, os, online, health_score,
                      first_seen, last_seen, updated_at
               FROM hosts ORDER BY health_score ASC, name""", fetch=True) or []

    def host_detail(self, host_id):
        try:
            host_id = int(host_id)
        except (ValueError, TypeError):
            return {"error": "нужен числовой id"}
        host = self.svc.db.execute(
            "SELECT * FROM hosts WHERE id = ?", (host_id,), fetch=True)
        if not host:
            return {"error": "машина не найдена"}
        events = self.svc.db.execute(
            """SELECT timestamp, kind, severity, source, text FROM events
               WHERE host_id = ? ORDER BY id DESC LIMIT 50""",
            (host_id,), fetch=True) or []
        journal = getattr(getattr(self.svc, "journal", None), "gateway", None)
        if journal:
            works = journal.list(limit=30, host=host[0]["name"])
        else:
            works = self.svc.db.execute(
                """SELECT timestamp, source, user_name, text, minutes FROM journal
                   WHERE host_id = ? ORDER BY id DESC LIMIT 30""",
                (host_id,), fetch=True) or []
        d = dict(host[0])
        d["events"] = events
        d["journal"] = works
        return d

    # ---------- события ----------

    def note_event(self, host_id, kind, severity, source, text,
                   dedup_key=None, dedup_hours=12):
        """Событие с дедупликацией по ключу в окне часов."""
        severity = severity if severity in SEVERITY_WEIGHT else "MEDIUM"
        db = self.svc.db
        now = _now_iso()
        try:
            with db.connection() as conn:
                # BEGIN IMMEDIATE сериализует проверку и вставку: параллельные
                # вызовы с одним ключом не создадут дубли.
                conn.execute("BEGIN IMMEDIATE")
                if dedup_key:
                    win = max(1, int(dedup_hours))
                    dup = conn.execute(
                        """SELECT id FROM events
                           WHERE dedup_key = ?
                             AND datetime(timestamp) > datetime(?)
                           LIMIT 1""",
                        (dedup_key, DatabaseManager.safe_cutoff(hours=win))).fetchone()
                    if dup:
                        conn.commit()
                        return {"ok": True, "dedup": True}
                conn.execute(
                    """INSERT INTO events (timestamp, host_id, kind, severity,
                                           source, text, dedup_key)
                       VALUES (?,?,?,?,?,?,?)""",
                    (now, host_id, str(kind)[:32], severity, str(source)[:16],
                     (text or "")[:1000], dedup_key))
                conn.commit()
        except Exception as e:
            logger.warning("note_event %s: %s", dedup_key, e)

        label = ""
        host_name = None
        if host_id:
            h = db.execute("SELECT name FROM hosts WHERE id = ?",
                           (host_id,), fetch=True)
            if h:
                label = f" [{h[0]['name']}]"
                host_name = h[0]["name"]
        try:
            self.svc.push_alert(
                f"WATCH_{kind}".upper()[:40],
                f"{severity}: {text}{label}", source, rate=300)
        except Exception:
            pass
        try:
            healing = getattr(self.svc, "healing", None)
            if healing:
                healing.on_event(host_id, kind, severity, host_name)
        except Exception as e:
            logger.debug("healing: %s", e)
        return {"ok": True}

    def recent_events(self, limit=80, host_id=None):
        limit = min(max(int(limit or 80), 1), 300)
        sql = """SELECT e.timestamp, e.kind, e.severity, e.source, e.text,
                        COALESCE(h.name,'') AS host
                 FROM events e LEFT JOIN hosts h ON h.id = e.host_id"""
        params = []
        if host_id:
            sql += " WHERE e.host_id = ?"
            params.append(int(host_id))
        sql += " ORDER BY e.id DESC LIMIT ?"
        params.append(limit)
        return self.svc.db.execute(sql, tuple(params), fetch=True) or []

    # ---------- карма ----------

    def recompute_health(self):
        rows = self.svc.db.execute("SELECT id FROM hosts", fetch=True) or []
        changed = 0
        for r in rows:
            events = self.svc.db.execute(
                """SELECT severity,
                          julianday(?) - julianday(timestamp) AS age
                   FROM events
                   WHERE host_id = ?
                     AND datetime(timestamp) > datetime(?)""",
                (DatabaseManager.safe_cutoff(), r["id"],
                 DatabaseManager.safe_cutoff(days=WINDOW_DAYS)), fetch=True) or []
            penalty = 0.0
            for e in events:
                w = SEVERITY_WEIGHT.get(e["severity"], 1)
                age = max(0.0, float(e["age"] or 0))
                decay = max(0.0, 1.0 - age / WINDOW_DAYS)
                penalty += w * decay
            score = max(0, min(100, round(100 - penalty)))
            self.svc.db.execute(
                "UPDATE hosts SET health_score = ?, updated_at = ? WHERE id = ?",
                (score, _now_iso(), r["id"]))
            # снапшот истории: не чаще раза в 6 часов на машину
            last = self.svc.db.execute(
                """SELECT timestamp FROM karma_history WHERE host_id = ?
                   ORDER BY id DESC LIMIT 1""", (r["id"],), fetch=True)
            need_snapshot = True
            if last:
                try:
                    prev = datetime.fromisoformat(last[0]["timestamp"])
                    if prev.tzinfo is None:
                        prev = prev.astimezone()  # legacy localtime
                    age_h = ((DatabaseManager.now_utc() - prev)
                             .total_seconds() / 3600.0)
                    need_snapshot = age_h >= 6
                except Exception:
                    pass
            if need_snapshot:
                self.svc.db.execute(
                    """INSERT INTO karma_history (timestamp, host_id, score)
                       VALUES (?,?,?)""", (_now_iso(), r["id"], score))
            changed += 1
        logger.info("Карма пересчитана для %s машин", changed)
        return {"ok": True, "hosts": changed}

    def karma_history(self, host_id, limit=120):
        rows = self.svc.db.execute(
            """SELECT score FROM karma_history WHERE host_id = ?
               ORDER BY id DESC LIMIT ?""",
            (host_id, min(max(int(limit), 2), 400)), fetch=True) or []
        return [r["score"] for r in reversed(rows)]

    def worst_hosts(self, n=5):
        return self.svc.db.execute(
            """SELECT name, health_score, online FROM hosts
               ORDER BY health_score ASC LIMIT ?""",
            (min(max(int(n), 1), 20),), fetch=True) or []
