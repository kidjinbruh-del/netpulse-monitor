"""
Database Manager - работа с SQLite
"""

import sqlite3
import queue
import threading
import time
import logging
import os
from pathlib import Path
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

logger = logging.getLogger(__name__)

DB_PATH = "network_stats.db"
SCHEMA_VERSION = 3
TZ_NAIVE_DEFAULT = 1  # 1 = legacy localtime, 0 = UTC

class DatabaseManager:
    """Потокобезопасный менеджер БД с пулом соединений
    
    Новые записи пишутся в UTC через now_utc() и помечаются tz_naive = 0.
    Записи, созданные до миграции, остаются в localtime и помечаются
    tz_naive = 1; фильтры учитывают обе категории.
    """
    
    @staticmethod
    def now_utc():
        """Текущее время в UTC (timezone-aware)."""
        return datetime.now(timezone.utc)

    @staticmethod
    def time_window(column, window, op='>'):
        """SQL-фильтр по времени с учётом tz_naive.

        window — модификатор SQLite ('-3 hours') или выражение с ? (напр.
        "? || ' hours'"). Второй случай требует ДВА параметра в запросе.
        """
        # equality по tz_naive первым, range по timestamp — индекс (tz_naive, timestamp).
        return (
            f"((tz_naive = 0 AND {column} {op} "
            f"strftime('%Y-%m-%dT%H:%M:%S','now', {window})) "
            f"OR (tz_naive = 1 AND {column} {op} "
            f"strftime('%Y-%m-%dT%H:%M:%S','now','localtime', {window})))"
        )

    @staticmethod
    def safe_cutoff(**delta):
        """Граница окна для таблиц без tz_naive: покрывает UTC и localtime."""
        utc = DatabaseManager.now_utc() - timedelta(**delta)
        local = datetime.now().astimezone() - timedelta(**delta)
        # min() сравнивает абсолютные моменты; обе даты обязаны быть aware.
        return min(utc, local).replace(tzinfo=None).isoformat()

    ALLOWED_TABLES = {'traffic', 'pings', 'traces', 'alerts', 'security_log', 'ai_predictions'}
    
    def __init__(self, db_path=DB_PATH, pool_size=3):
        if pool_size < 1:
            raise ValueError("pool_size must be positive")
        self.backend = os.environ.get('NETPULSE_DB_BACKEND', 'sqlite').lower()
        if str(db_path).startswith(('postgresql://', 'postgres://')):
            self.backend = 'postgresql'
        self.db_path = db_path
        self._pool = queue.Queue(maxsize=pool_size)
        self._lock = threading.RLock()
        self._closed = False
        self._metrics = {'queries': 0, 'errors': 0, 'pool_waits': 0}
        
        for i in range(pool_size):
            try:
                conn = self._create_connection()
                self._pool.put(conn)
                logger.debug(f"Соединение {i+1}/{pool_size} создано")
            except Exception as e:
                logger.error(f"Ошибка создания соединения {i+1}: {e}")
        
        if not self._pool.empty():
            self.init_db()
    
    def _init_postgres(self):
        schema_file = Path(__file__).resolve().parents[1] / 'deploy' / 'postgres' / 'init.sql'
        try:
            with self.connection() as conn:
                conn.execute(schema_file.read_text(encoding='utf-8'))
                conn.commit()
            logger.info('PostgreSQL schema инициализирована')
            return True
        except Exception as exc:
            logger.error('Ошибка инициализации PostgreSQL: %s', exc)
            return False

    def _adapt_postgres_sql(self, query, params):
        from core.pg_dialect import translate_sql
        translated = translate_sql(query)
        if isinstance(params, dict):
            return translated, params
        return translated, {str(i): value for i, value in enumerate(params, 1)}

    def _create_connection(self):
        if self.backend == 'postgresql':
            import psycopg
            from psycopg.rows import dict_row
            dsn = self.db_path if str(self.db_path).startswith(('postgresql://', 'postgres://')) \
                else os.environ.get('NETPULSE_PG_DSN')
            if not dsn:
                raise RuntimeError('NETPULSE_PG_DSN or postgresql:// db_path is required')
            conn = psycopg.connect(dsn, autocommit=False, row_factory=dict_row)
            return conn
        conn = sqlite3.connect(self.db_path, timeout=30, check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA cache_size=-8000")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.row_factory = sqlite3.Row
        return conn
    
    @contextmanager
    def connection(self):
        if self._closed:
            raise RuntimeError("DatabaseManager закрыт")
        
        conn = None
        start_time = time.time()
        
        try:
            try:
                conn = self._pool.get(timeout=5)
            except queue.Empty:
                logger.warning("Пул соединений пуст, создаем временное")
                conn = self._create_connection()
            
            self._metrics['pool_waits'] += time.time() - start_time
            
            try:
                conn.execute("SELECT 1")
            except (sqlite3.Error, Exception) as exc:
                logger.debug("Recreating stale pooled connection: %s", exc)
                try:
                    conn.close()
                except:
                    pass
                conn = self._create_connection()
            
            yield conn
            
        except Exception as e:
            logger.error(f"Ошибка получения соединения: {e}")
            raise
            
        finally:
            if conn is not None:
                try:
                    conn.rollback()
                    # Serialize with close(): never return a borrowed connection to a closed pool.
                    with self._lock:
                        if self._closed:
                            conn.close()
                        else:
                            try:
                                self._pool.put_nowait(conn)
                            except queue.Full:
                                conn.close()
                except sqlite3.Error:
                    conn.close()

    def init_db(self):
        """Инициализация БД"""
        if self.backend == 'postgresql':
            return self._init_postgres()
        try:
            with self.connection() as conn:
                # Сначала создаём таблицы, затем мигрируем старые схемы
                conn.execute('''CREATE TABLE IF NOT EXISTS traffic (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL, 
                    speed REAL,
                    bytes_in INTEGER, 
                    bytes_out INTEGER,
                    bytes_in_delta INTEGER DEFAULT 0,
                    bytes_out_delta INTEGER DEFAULT 0,
                    anomaly_score REAL DEFAULT 0
                )''')
                
                conn.execute('''CREATE TABLE IF NOT EXISTS pings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL, 
                    ping_ms REAL,
                    loss INTEGER DEFAULT 0,
                    jitter REAL DEFAULT 0,
                    target TEXT DEFAULT '8.8.8.8'
                )''')
                
                conn.execute('''CREATE TABLE IF NOT EXISTS traces (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL, 
                    target TEXT,
                    hops INTEGER, 
                    avg_ms REAL
                )''')
                
                conn.execute('''CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL, 
                    alert_type TEXT,
                    message TEXT,
                    acknowledged INTEGER DEFAULT 0,
                    source TEXT DEFAULT 'system'
                )''')
                
                conn.execute('''CREATE TABLE IF NOT EXISTS security_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL, 
                    threat_type TEXT,
                    severity TEXT, 
                    details TEXT,
                    resolved INTEGER DEFAULT 0
                )''')
                
                conn.execute('''CREATE TABLE IF NOT EXISTS ai_predictions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    metric TEXT,
                    current_value REAL,
                    predicted_value REAL,
                    confidence REAL,
                    trend REAL
                )''')

                # --- Платформа отдела (v3): парк, события, журнал, кнопки ---
                conn.execute('''CREATE TABLE IF NOT EXISTS hosts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT UNIQUE NOT NULL,
                    ip TEXT, os TEXT,
                    first_seen TEXT, last_seen TEXT, updated_at TEXT,
                    online INTEGER DEFAULT 0,
                    health_score INTEGER DEFAULT 100
                )''')

                conn.execute('''CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    host_id INTEGER,
                    kind TEXT, severity TEXT DEFAULT 'MEDIUM',
                    source TEXT DEFAULT 'watchdog',
                    text TEXT, dedup_key TEXT
                )''')

                conn.execute('''CREATE TABLE IF NOT EXISTS journal (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source TEXT DEFAULT 'manual',
                    host_id INTEGER,
                    user_name TEXT,
                    text TEXT NOT NULL,
                    minutes INTEGER DEFAULT 0
                )''')

                conn.execute('''CREATE TABLE IF NOT EXISTS runbook_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    runbook TEXT, params TEXT,
                    actor TEXT DEFAULT 'admin', target TEXT,
                    exit_code INTEGER, output TEXT
                )''')

                conn.execute('''CREATE TABLE IF NOT EXISTS backup_status (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    resource TEXT UNIQUE NOT NULL,
                    path TEXT, interval_h INTEGER DEFAULT 24,
                    last_ok TEXT, ok INTEGER DEFAULT 0
                )''')

                # T3: блокировки брутфорса переживают перезапуск процесса.
                conn.execute('''CREATE TABLE IF NOT EXISTS auth_blocks (
                    ip TEXT PRIMARY KEY,
                    fails INTEGER DEFAULT 0,
                    blocked_until REAL DEFAULT 0
                )''')

                # T2: короткоживущие серверные сессии за флагом.
                conn.execute('''CREATE TABLE IF NOT EXISTS auth_sessions (
                    token TEXT PRIMARY KEY,
                    refresh_token TEXT,
                    user TEXT, role TEXT, ip TEXT,
                    expires_at REAL, refresh_expires_at REAL, created_at REAL
                )''')

                
                # Миграция старых схем (добавление колонок) ДО создания индексов,
                # иначе индексы по новым колонкам упадут на старых таблицах
                self._migrate_tables(conn)

                conn.execute("CREATE INDEX IF NOT EXISTS idx_traffic_ts ON traffic(timestamp)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_pings_ts ON pings(timestamp)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_security_ts ON security_log(timestamp)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_pings_target ON pings(target)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_predictions_ts ON ai_predictions(timestamp)")
                # T1: составные индексы для фильтров (tz_naive = 0/1 AND timestamp > ?).
                for table in self.ALLOWED_TABLES:
                    conn.execute(
                        f"CREATE INDEX IF NOT EXISTS idx_{table}_tz_ts "
                        f"ON {table}(tz_naive, timestamp)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_events_host ON events(host_id)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_events_dedup ON events(dedup_key)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_journal_ts ON journal(timestamp)")

                current_version = conn.execute("PRAGMA user_version").fetchone()[0]
                if current_version < SCHEMA_VERSION:
                    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                    logger.info(f"Схема БД обновлена: v{current_version} -> v{SCHEMA_VERSION}")

                conn.commit()
                logger.info("База данных инициализирована")
                return True
        except Exception as e:
            logger.error(f"Ошибка инициализации БД: {e}")
            return False
    
    def _migrate_tables(self, conn):
        """Миграция существующих таблиц (вызывается ПОСЛЕ их создания)"""
        try:
            # Проверяем и добавляем недостающие колонки
            cursor = conn.execute("PRAGMA table_info(pings)")
            columns = [row[1] for row in cursor.fetchall()]
            
            if 'jitter' not in columns:
                conn.execute("ALTER TABLE pings ADD COLUMN jitter REAL DEFAULT 0")
            if 'target' not in columns:
                conn.execute("ALTER TABLE pings ADD COLUMN target TEXT DEFAULT '8.8.8.8'")
            
            cursor = conn.execute("PRAGMA table_info(alerts)")
            columns = [row[1] for row in cursor.fetchall()]
            if 'acknowledged' not in columns:
                conn.execute("ALTER TABLE alerts ADD COLUMN acknowledged INTEGER DEFAULT 0")
            if 'source' not in columns:
                conn.execute("ALTER TABLE alerts ADD COLUMN source TEXT DEFAULT 'system'")
            
            cursor = conn.execute("PRAGMA table_info(traffic)")
            columns = [row[1] for row in cursor.fetchall()]
            if 'bytes_in_delta' not in columns:
                conn.execute("ALTER TABLE traffic ADD COLUMN bytes_in_delta INTEGER DEFAULT 0")
            if 'bytes_out_delta' not in columns:
                conn.execute("ALTER TABLE traffic ADD COLUMN bytes_out_delta INTEGER DEFAULT 0")
            if 'anomaly_score' not in columns:
                conn.execute("ALTER TABLE traffic ADD COLUMN anomaly_score REAL DEFAULT 0")
            
            cursor = conn.execute("PRAGMA table_info(security_log)")
            columns = [row[1] for row in cursor.fetchall()]
            if 'resolved' not in columns:
                conn.execute("ALTER TABLE security_log ADD COLUMN resolved INTEGER DEFAULT 0")

            # T2 + CSRF: токен защиты от подделки межсайтовых запросов,
            # привязанный к серверной сессии.
            cursor = conn.execute("PRAGMA table_info(auth_sessions)")
            columns = [row[1] for row in cursor.fetchall()]
            if 'csrf_token' not in columns:
                conn.execute("ALTER TABLE auth_sessions ADD COLUMN csrf_token TEXT")

            # UTC-миграция: старые записи помечаются tz_naive = 1 (localtime),
            # новые записи помечаются явно tz_naive = 0 (UTC).
            for table in self.ALLOWED_TABLES:
                cols = [row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()]
                if 'tz_naive' not in cols:
                    conn.execute(
                        f"ALTER TABLE {table} ADD COLUMN tz_naive "
                        f"INTEGER NOT NULL DEFAULT {TZ_NAIVE_DEFAULT}")

            conn.commit()
        except Exception as e:
            logger.warning(f"Ошибка миграции таблиц: {e}")
    
    def execute(self, query, params=(), fetch=False, retries=3):
        """Выполнение запроса"""
        if self._closed:
            # Гонка на завершении приложения: тихо игнорируем вместо падения
            logger.debug("Запрос после закрытия DatabaseManager пропущен")
            return None
        
        self._metrics['queries'] += 1
        
        for attempt in range(retries):
            try:
                with self.connection() as conn:
                    if self.backend == 'postgresql':
                        query, params = self._adapt_postgres_sql(query, params)
                    cursor = conn.execute(query, params)
                    if fetch:
                        return [dict(row) for row in cursor.fetchall()]
                    else:
                        conn.commit()
                        return cursor.rowcount
            except sqlite3.OperationalError as e:
                if "database is locked" in str(e) and attempt < retries - 1:
                    time.sleep(0.1 * (2 ** attempt))
                    continue
                self._metrics['errors'] += 1
                logger.error(f"SQL ошибка: {e}")
                return None
            except Exception as e:
                self._metrics['errors'] += 1
                logger.error(f"Ошибка выполнения: {e}")
                return None
        
        return None
    
    def execute_many(self, query, params_list, retries=3):
        """Массовое выполнение запросов"""
        if self._closed or not params_list:
            return False
        
        for attempt in range(retries):
            try:
                with self.connection() as conn:
                    if self.backend == 'postgresql':
                        from core.pg_dialect import translate_sql
                        query = translate_sql(query)
                        params_list = [
                            p if isinstance(p, dict) else {str(i): v for i, v in enumerate(p, 1)}
                            for p in params_list
                        ]
                    conn.executemany(query, params_list)
                    conn.commit()
                    return True
            except sqlite3.OperationalError as e:
                if "database is locked" in str(e) and attempt < retries - 1:
                    time.sleep(0.1 * (2 ** attempt))
                    continue
                logger.error(f"Ошибка массового выполнения: {e}")
                return False
            except Exception as e:
                logger.error(f"Ошибка массового выполнения: {e}")
                return False
        
        return False
    
    def cleanup_old_records(self, days=None):
        """Очистка старых записей"""
        if self._closed:
            return False
        
        if days is None:
            days = 30  # По умолчанию
        
        try:
            days = int(days)
            if days < 1:
                days = 30
        except (ValueError, TypeError):
            days = 30
        
        if self.backend == 'postgresql':
            try:
                with self.connection() as conn:
                    deleted_total = 0
                    cutoff = self.safe_cutoff(days=days)
                    for table in self.ALLOWED_TABLES:
                        cursor = conn.execute(
                            f"DELETE FROM {table} WHERE timestamp < %(cutoff)s",
                            {'cutoff': cutoff})
                        deleted_total += cursor.rowcount
                    conn.commit()
                    return True
            except Exception as exc:
                logger.error('Ошибка очистки PostgreSQL: %s', exc)
                return False

        try:
            with self.connection() as conn:
                deleted_total = 0
                for table in self.ALLOWED_TABLES:
                    cols = [row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()]
                    if 'tz_naive' in cols:
                        cursor = conn.execute(
                            f"DELETE FROM {table} WHERE "
                            + self.time_window('timestamp', "? || ' days'", '<'),
                            (f"-{days}", f"-{days}"))
                    else:
                        cursor = conn.execute(
                            f"DELETE FROM {table} WHERE datetime(timestamp) < "
                            "datetime('now','localtime', ? || ' days')", (f"-{days}",))
                    deleted_total += cursor.rowcount
                
                if deleted_total > 0:
                    conn.commit()
                    logger.info(f"Очищены записи старше {days} дней (удалено: {deleted_total})")
                    
                    if deleted_total > 1000:
                        try:
                            conn.execute("VACUUM")
                            conn.commit()
                            logger.info("VACUUM выполнен")
                        except sqlite3.OperationalError as e:
                            if "cannot VACUUM" in str(e):
                                logger.warning("VACUUM не выполнен (активна транзакция)")
                            else:
                                raise
                else:
                    logger.info(f"Нет записей для очистки (старше {days} дней)")
                
                return True
                
        except Exception as e:
            logger.error(f"Ошибка очистки БД: {e}")
            return False
    
    def get_metrics(self):
        return {
            **self._metrics,
            'pool_size': self._pool.qsize(),
            'pool_max': self._pool.maxsize
        }
    
    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            while True:
                try:
                    conn = self._pool.get_nowait()
                except queue.Empty:
                    break
                try:
                    if self.backend != 'postgresql':
                        conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
                except sqlite3.Error:
                    pass
                finally:
                    conn.close()
        logger.info("DatabaseManager закрыт")
