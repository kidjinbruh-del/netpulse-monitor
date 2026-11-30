use super::{bounded_json, bounded_json_limit, private_response, validate_origin, Cluster};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, RawQuery, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use reqwest::{Client, Url};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::env;
use std::error::Error;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::sync::OnceCell;

const MAX_RESULTS: usize = 16 * 1024 * 1024;
const WRITE: &str = "db/request?transaction&level=strong&associative&timeout=750ms";
const READ: &str =
    "db/query?level=linearizable&linearizable_timeout=650ms&associative&timeout=750ms";
const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS netpulse_journal (
    id INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL, source TEXT NOT NULL, host TEXT NOT NULL,
    user_name TEXT NOT NULL, text TEXT NOT NULL, minutes INTEGER NOT NULL,
    imported_at TEXT, deleted INTEGER NOT NULL DEFAULT 0)";
const CREATE: &str = "INSERT INTO netpulse_journal(request_id,timestamp,source,host,user_name,text,minutes,imported_at)
    VALUES(?,COALESCE(?,strftime('%Y-%m-%dT%H:%M:%SZ','now')),?,?,?,?,?,?)
    ON CONFLICT(request_id) DO NOTHING";

struct Journal {
    client: Client,
    nodes: Vec<Url>,
    voters: BTreeSet<String>,
    user: String,
    password: String,
    token: String,
    schema: OnceCell<()>,
    telemetry: Cluster,
}

type JournalState = State<Arc<Journal>>;

pub fn router(client: Client, telemetry: Cluster) -> Result<Router, Box<dyn Error>> {
    let Some(origins) = env::var_os("NETPULSE_CLUSTER_JOURNAL_NODES") else {
        return Ok(Router::new());
    };
    let nodes = origins
        .to_str()
        .ok_or("journal origin list must be valid UTF-8")?
        .split(',')
        .map(|value| validate_origin(value.trim()))
        .collect::<Result<Vec<_>, _>>()?;
    if nodes.len() != 3 || nodes.iter().collect::<BTreeSet<_>>().len() != 3 {
        return Err("configure exactly three distinct journal voter origins".into());
    }
    let names = env::var("NETPULSE_CLUSTER_JOURNAL_VOTERS")?;
    let voters: BTreeSet<_> = names
        .split(',')
        .map(|name| name.trim().to_owned())
        .collect();
    if voters.len() != 3 || voters.iter().any(|name| name.is_empty()) {
        return Err("configure exactly three distinct journal voter IDs".into());
    }
    let token = env::var("NETPULSE_CLUSTER_JOURNAL_TOKEN")?;
    if token == telemetry.token.as_ref()
        || token.len() < 32
        || token.len() > 256
        || !token.bytes().all(|value| value.is_ascii_graphic())
    {
        return Err("configure a distinct 32–256 ASCII character journal token".into());
    }
    let user = env::var("NETPULSE_CLUSTER_JOURNAL_USER")?;
    let password = env::var("NETPULSE_CLUSTER_JOURNAL_PASSWORD")?;
    if user.is_empty() || user.contains(':') || password.is_empty() {
        return Err("configure nonempty rqlite credentials".into());
    }
    let journal = Arc::new(Journal {
        client,
        nodes,
        voters,
        user,
        password,
        token,
        schema: OnceCell::new(),
        telemetry,
    });
    Ok(Router::new()
        .route("/api/journal", get(list).post(add))
        .route("/api/journal/report", get(report))
        .route("/api/journal/status", get(status))
        .route("/api/journal/delete", post(remove))
        .layer(DefaultBodyLimit::max(32 * 1024))
        .with_state(journal))
}

impl Journal {
    fn authorized(&self, headers: &HeaderMap) -> bool {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        values
            .next()
            .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "))
            .is_some_and(|token| bool::from(token.ct_eq(self.token.as_bytes())))
            && values.next().is_none()
    }

    async fn members(&self, node: &Url) -> Option<Vec<Value>> {
        let response = self
            .client
            .get(node.join("nodes?ver=2&timeout=225ms").ok()?)
            .basic_auth(&self.user, Some(&self.password))
            .send()
            .await
            .ok()?;
        let (_, body) = bounded_json(response).await?;
        let members = body.get("nodes")?.as_array()?;
        let voters = members
            .iter()
            .filter(|member| member["voter"] == true)
            .map(|member| member.get("id")?.as_str().map(str::to_owned))
            .collect::<Option<BTreeSet<_>>>()?;
        let published_origins_match = members
            .iter()
            .filter(|member| member["voter"] == true && member["reachable"] == true)
            .all(|member| {
                member
                    .get("api_addr")
                    .and_then(Value::as_str)
                    .and_then(|address| validate_origin(address).ok())
                    .is_some_and(|address| self.nodes.contains(&address))
            });
        (voters == self.voters && published_origins_match).then(|| members.clone())
    }

    async fn send(&self, path: &str, statements: Value) -> Result<Vec<Value>, ()> {
        let data = statements.to_string();
        let size = statements.as_array().ok_or(())?.len();
        for node in &self.nodes {
            let result = tokio::time::timeout(Duration::from_millis(1_350), async {
                self.members(node).await?;
                let response = self
                    .client
                    .post(node.join(path).ok()?)
                    .basic_auth(&self.user, Some(&self.password))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(data.clone())
                    .send()
                    .await
                    .ok()?;
                let (_, mut parsed) = bounded_json_limit(response, MAX_RESULTS).await?;
                let results = parsed.get_mut("results")?.take();
                let results = results.as_array()?;
                if results.len() != size
                    || results
                        .iter()
                        .any(|row| row.get("error").is_some() || !row.is_object())
                {
                    return None;
                }
                Some(results.to_vec())
            })
            .await
            .ok()
            .flatten();
            if let Some(results) = result {
                return Ok(results);
            }
        }
        Err(())
    }

    async fn ensure_schema(&self) -> Result<(), ()> {
        self.schema.get_or_try_init(|| async {
            self.send(WRITE, json!([SCHEMA,
                "CREATE INDEX IF NOT EXISTS netpulse_journal_order ON netpulse_journal(deleted,id)",
                "CREATE INDEX IF NOT EXISTS netpulse_journal_time ON netpulse_journal(deleted,timestamp)"
            ])).await?;
            Ok(())
        }).await.copied()
    }

    async fn request(&self, path: &str, sql: Value) -> Result<Vec<Value>, ()> {
        self.ensure_schema().await?;
        self.send(path, sql).await
    }
}

fn response(status: StatusCode, value: Value) -> Response {
    private_response(status, Body::from(value.to_string()), None)
}

fn unauthorized() -> Response {
    response(StatusCode::UNAUTHORIZED, json!({"error": "unauthorized"}))
}

fn unavailable() -> Response {
    response(
        StatusCode::SERVICE_UNAVAILABLE,
        json!({"error": "journal quorum unavailable"}),
    )
}

fn bad_request(message: &str) -> Response {
    response(StatusCode::BAD_REQUEST, json!({"error": message}))
}

fn query(raw: &Option<String>) -> Vec<(String, String)> {
    let mut url = Url::parse("http://127.0.0.1").expect("fixed query base");
    url.set_query(raw.as_deref());
    url.query_pairs().into_owned().collect()
}

fn param<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn rows(result: &Value) -> Value {
    result.get("rows").cloned().unwrap_or_else(|| json!([]))
}

async fn status(State(store): JournalState, headers: HeaderMap) -> Response {
    if !store.authorized(&headers) {
        return unauthorized();
    }
    let (first, second, third, quorum) = tokio::join!(
        store.members(&store.nodes[0]),
        store.members(&store.nodes[1]),
        store.members(&store.nodes[2]),
        store.send(READ, json!(["SELECT 1"])),
    );
    let reports: Vec<_> = [first, second, third].into_iter().flatten().collect();
    let voted_leaders: Vec<_> = reports
        .iter()
        .filter_map(|report| {
            let mut leaders = report
                .iter()
                .filter(|node| node["voter"] == true && node["leader"] == true);
            let lead = leaders.next()?.get("id")?.as_str()?;
            leaders.next().is_none().then_some(lead)
        })
        .collect();
    let leader = voted_leaders.first().copied().filter(|candidate| {
        quorum.is_ok()
            && voted_leaders.len() >= 2
            && voted_leaders.iter().all(|vote| vote == candidate)
    });
    let nodes: Vec<_> = store
        .voters
        .iter()
        .map(|id| {
            let reachable = reports.iter().any(|report| {
                report
                    .iter()
                    .any(|node| node["id"].as_str() == Some(id) && node["reachable"] == true)
            });
            json!({"id":id, "reachable": reachable})
        })
        .collect();
    let quorum_ok = quorum.is_ok();
    // Без кворума статус не должен выглядеть «успешным»: UI показывает
    // ok=false и честно сообщает, что журнал недоступен.
    response(
        StatusCode::OK,
        json!({
            "ok":quorum_ok,"configured":true,"nodes":nodes,"quorum":quorum_ok,"leader":leader,
            "telemetry":store.telemetry.selected().map(|(role, _)| role),
        }),
    )
}

async fn list(State(store): JournalState, headers: HeaderMap, RawQuery(raw): RawQuery) -> Response {
    if !store.authorized(&headers) {
        return unauthorized();
    }
    let params = query(&raw);
    let limit = param(&params, "limit")
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(150)
        .clamp(1, 500);
    let source = param(&params, "source").unwrap_or("");
    let term = format!("%{}%", param(&params, "q").unwrap_or(""));
    let host = param(&params, "host").unwrap_or("");
    let recent = param(&params, "hours").and_then(|value| value.parse::<u32>().ok());
    let since = recent.map_or_else(
        || "-1000000 days".into(),
        |hours| format!("-{} hours", hours.min(8760)),
    );
    let result = store
        .request(
            READ,
            json!([[
                "SELECT id,timestamp,source,host,user_name,text,minutes FROM netpulse_journal
         WHERE deleted=0 AND (?='' OR source=?) AND (?='' OR host=?)
           AND (text LIKE ? OR user_name LIKE ?)
           AND julianday(timestamp) >= julianday('now',?)
         ORDER BY id DESC LIMIT ?",
                source,
                source,
                host,
                host,
                term,
                term,
                since,
                limit
            ]]),
        )
        .await;
    match result {
        Ok(entries) => response(StatusCode::OK, json!({"entries": rows(&entries[0])})),
        Err(()) => unavailable(),
    }
}

fn field<'a>(body: &'a Value, name: &str, default: &'a str, max: usize) -> Option<&'a str> {
    let text = match body.get(name) {
        Some(value) => value.as_str()?,
        None => default,
    };
    (text.chars().count() <= max).then_some(text)
}

fn iso_utc(value: &str) -> bool {
    let bytes = value.as_bytes();
    let fixed: &[(usize, u8)] = match bytes.len() {
        20 => &[
            (4, b'-'),
            (7, b'-'),
            (10, b'T'),
            (13, b':'),
            (16, b':'),
            (19, b'Z'),
        ],
        27 => &[
            (4, b'-'),
            (7, b'-'),
            (10, b'T'),
            (13, b':'),
            (16, b':'),
            (19, b'.'),
            (26, b'Z'),
        ],
        _ => return false,
    };
    fixed.iter().all(|(index, byte)| bytes[*index] == *byte)
        && bytes.iter().enumerate().all(|(index, byte)| {
            fixed.iter().any(|(separator, _)| index == *separator) || byte.is_ascii_digit()
        })
}

async fn add(State(store): JournalState, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if !store.authorized(&headers) {
        return unauthorized();
    }
    let id = body
        .get("request_id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !(16..=128).contains(&id.len())
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
    {
        return bad_request("valid request_id required");
    }
    let (Some(source), Some(host), Some(user), Some(text)) = (
        field(&body, "source", "manual", 16),
        field(&body, "host", "", 255),
        field(&body, "user_name", "", 80),
        field(&body, "text", "", 4000),
    ) else {
        return bad_request("invalid journal fields");
    };
    let Some(minutes) = body
        .get("minutes")
        .map_or(Some(0), Value::as_i64)
        .filter(|value| (0..=1_000_000).contains(value))
    else {
        return bad_request("invalid minutes");
    };
    if source.trim().is_empty() || text.trim().is_empty() {
        return bad_request("source and text required");
    }
    let imported = match body.get("timestamp") {
        Some(value) if value.as_str().is_some_and(iso_utc) && id.starts_with("import-") => {
            value.as_str()
        }
        None => None,
        _ => return bad_request("timestamp is restricted to historical import"),
    };
    let expected = json!({"source":source,"host":host,"user_name":user,"text":text,"minutes":minutes,"imported_at":imported});
    let result = store.request(WRITE, json!([
        [CREATE,id,imported,source,host,user,text,minutes,imported],
        ["SELECT id,source,host,user_name,text,minutes,imported_at,deleted FROM netpulse_journal WHERE request_id=?", id]
    ])).await;
    let Ok(results) = result else {
        return unavailable();
    };
    let result_rows = rows(&results[1]);
    let Some(row) = result_rows.get(0) else {
        return unavailable();
    };
    if expected
        .as_object()
        .expect("canonical fields")
        .iter()
        .any(|(name, value)| &row[name] != value)
    {
        return response(
            StatusCode::CONFLICT,
            json!({"error":"request_id already used"}),
        );
    }
    response(
        StatusCode::OK,
        json!({"ok":true, "id":row["id"], "deleted":row["deleted"] == 1}),
    )
}

async fn remove(
    State(store): JournalState,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if !store.authorized(&headers) {
        return unauthorized();
    }
    let Some(id) = body.get("id").and_then(Value::as_i64).filter(|id| *id > 0) else {
        return bad_request("valid id required");
    };
    match store
        .request(
            WRITE,
            json!([
                ["UPDATE netpulse_journal SET deleted=1 WHERE id=?", id],
                ["SELECT id FROM netpulse_journal WHERE id=?", id]
            ]),
        )
        .await
    {
        Ok(set) if rows(&set[1]).get(0).is_some() => {
            response(StatusCode::OK, json!({"ok":true,"deleted":id}))
        }
        Ok(_) => response(
            StatusCode::NOT_FOUND,
            json!({"error":"journal entry not found"}),
        ),
        Err(()) => unavailable(),
    }
}

async fn report(
    State(store): JournalState,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    if !store.authorized(&headers) {
        return unauthorized();
    }
    let params = query(&raw);
    let days = param(&params, "days")
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(30)
        .clamp(1, 365);
    let days_ago = format!("-{days} days");
    let condition =
        "FROM netpulse_journal WHERE deleted=0 AND julianday(timestamp) > julianday('now',?)";
    let result = store.request(READ, json!([
        [format!("SELECT COUNT(*) AS entries,COALESCE(SUM(minutes),0) AS minutes {condition}"),days_ago],
        [format!("SELECT source,COUNT(*) AS n,SUM(minutes) AS minutes {condition} GROUP BY source ORDER BY n DESC"),days_ago],
        [format!("SELECT COALESCE(NULLIF(user_name,''),'(без имени)') AS who,COUNT(*) AS n,SUM(minutes) AS minutes {condition} GROUP BY who ORDER BY minutes DESC,n DESC LIMIT 7"),days_ago],
        [format!("SELECT COALESCE(NULLIF(host,''),'(не указана)') AS host,COUNT(*) AS n,SUM(minutes) AS minutes {condition} GROUP BY host ORDER BY n DESC LIMIT 7"),days_ago],
        [format!("SELECT date(timestamp) AS day,COUNT(*) AS n,SUM(minutes) AS minutes {condition} GROUP BY day ORDER BY day"),days_ago],
    ])).await;
    match result {
        Ok(set) => {
            let totals = rows(&set[0]);
            let minutes = totals[0]["minutes"].as_i64().unwrap_or(0);
            response(
                StatusCode::OK,
                json!({
                    "days":days,"entries":totals[0]["entries"],"minutes":minutes,
                    "hours":(minutes as f64 / 6.0).round() / 10.0,
                    "by_source":rows(&set[1]),"top_users":rows(&set[2]),
                    "top_hosts":rows(&set[3]),"per_day":rows(&set[4])
                }),
            )
        }
        Err(()) => unavailable(),
    }
}
