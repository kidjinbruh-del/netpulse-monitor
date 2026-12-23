CREATE TABLE IF NOT EXISTS traffic (
    id BIGSERIAL PRIMARY KEY,
    timestamp TEXT NOT NULL,
    speed DOUBLE PRECISION,
    bytes_in BIGINT,
    bytes_out BIGINT,
    bytes_in_delta BIGINT DEFAULT 0,
    bytes_out_delta BIGINT DEFAULT 0,
    anomaly_score DOUBLE PRECISION DEFAULT 0,
    tz_naive SMALLINT NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS pings (
    id BIGSERIAL PRIMARY KEY,
    timestamp TEXT NOT NULL,
    ping_ms DOUBLE PRECISION,
    loss INTEGER DEFAULT 0,
    jitter DOUBLE PRECISION DEFAULT 0,
    target TEXT DEFAULT '8.8.8.8',
    tz_naive SMALLINT NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS traces (
    id BIGSERIAL PRIMARY KEY,
    timestamp TEXT NOT NULL,
    target TEXT,
    hops INTEGER,
    avg_ms DOUBLE PRECISION,
    tz_naive SMALLINT NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS alerts (
    id BIGSERIAL PRIMARY KEY,
    timestamp TEXT NOT NULL,
    alert_type TEXT,
    message TEXT,
    acknowledged SMALLINT DEFAULT 0,
    source TEXT DEFAULT 'system',
    tz_naive SMALLINT NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS security_log (
    id BIGSERIAL PRIMARY KEY,
    timestamp TEXT NOT NULL,
    threat_type TEXT,
    severity TEXT,
    details TEXT,
    resolved SMALLINT DEFAULT 0,
    tz_naive SMALLINT NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS ai_predictions (
    id BIGSERIAL PRIMARY KEY,
    timestamp TEXT NOT NULL,
    metric TEXT,
    current_value DOUBLE PRECISION,
    predicted_value DOUBLE PRECISION,
    confidence DOUBLE PRECISION,
    trend DOUBLE PRECISION,
    tz_naive SMALLINT NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS auth_blocks (
    ip TEXT PRIMARY KEY,
    fails INTEGER DEFAULT 0,
    blocked_until DOUBLE PRECISION DEFAULT 0
);

CREATE TABLE IF NOT EXISTS auth_sessions (
    token TEXT PRIMARY KEY,
    refresh_token TEXT,
    user_name TEXT,
    role TEXT,
    ip TEXT,
    expires_at DOUBLE PRECISION,
    refresh_expires_at DOUBLE PRECISION,
    created_at DOUBLE PRECISION,
    csrf_token TEXT
);

CREATE INDEX IF NOT EXISTS idx_traffic_timestamp ON traffic(timestamp);
CREATE INDEX IF NOT EXISTS idx_pings_timestamp ON pings(timestamp);
CREATE INDEX IF NOT EXISTS idx_traces_timestamp ON traces(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_security_timestamp ON security_log(timestamp);
CREATE INDEX IF NOT EXISTS idx_predictions_timestamp ON ai_predictions(timestamp);
