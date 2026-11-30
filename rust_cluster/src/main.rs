mod journal;

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use reqwest::{Client, Url};
use serde_json::Value;
use std::env;
use std::error::Error;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::time::{Instant, MissedTickBehavior};

const MAX_BODY: usize = 512 * 1024;
const INTERVAL: Duration = Duration::from_secs(1);
const DEADLINE: Duration = Duration::from_millis(800);
const FRESHNESS: Duration = Duration::from_secs(3);
const SOURCE_FRESHNESS_SECS: f64 = 10.0;

struct Backend {
    origin: Url,
    token: HeaderValue,
}

impl Backend {
    fn from_env(name: &str, token_name: &str) -> Result<Self, Box<dyn Error>> {
        let origin = validate_origin(&env::var(name)?)?;
        let raw = env::var(token_name)?;
        if raw.trim().is_empty() {
            return Err(format!("{token_name} is empty").into());
        }
        let mut token = HeaderValue::from_str(&raw)?;
        token.set_sensitive(true);
        Ok(Self { origin, token })
    }
}

fn validate_origin(raw: &str) -> Result<Url, Box<dyn Error>> {
    let origin = Url::parse(raw)?;
    if !origin.username().is_empty()
        || origin.password().is_some()
        || origin.query().is_some()
        || origin.fragment().is_some()
        || origin.path() != "/"
    {
        return Err("upstreams must be origins without credentials, paths or parameters".into());
    }
    let loopback = origin
        .host_str()
        .and_then(|host| host.trim_matches(['[', ']']).parse::<IpAddr>().ok())
        .is_some_and(|ip| ip.is_loopback());
    if origin.host().is_none()
        || (origin.scheme() != "https" && !(loopback && origin.scheme() == "http"))
    {
        return Err("upstreams require HTTPS; plain HTTP is supported on IP loopback".into());
    }
    Ok(origin)
}

struct Snapshot {
    bytes: axum::body::Bytes,
    accepted: Instant,
    source_timestamp: f64,
}

#[derive(Clone)]
struct Cluster {
    primary: watch::Receiver<Option<Arc<Snapshot>>>,
    standby: watch::Receiver<Option<Arc<Snapshot>>>,
    token: Arc<str>,
}

impl Cluster {
    fn selected(&self) -> Option<(&'static str, Arc<Snapshot>)> {
        [("primary", &self.primary), ("standby", &self.standby)]
            .into_iter()
            .find_map(|(name, backend)| {
                let sample = backend.borrow();
                sample
                    .as_ref()
                    .filter(|sample| {
                        sample.accepted.elapsed() <= FRESHNESS
                            && source_is_fresh(sample.source_timestamp)
                    })
                    .map(|sample| (name, Arc::clone(sample)))
            })
    }

    fn authorized(&self, headers: &HeaderMap) -> bool {
        let mut credentials = headers.get_all(header::AUTHORIZATION).iter();
        let Some(value) = credentials.next() else {
            return false;
        };
        credentials.next().is_none()
            && value
                .as_bytes()
                .strip_prefix(b"Bearer ")
                .is_some_and(|token| bool::from(token.ct_eq(self.token.as_bytes())))
    }
}

fn source_is_fresh(timestamp: f64) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |duration| duration.as_secs_f64());
    timestamp.is_finite() && (now - timestamp).abs() <= SOURCE_FRESHNESS_SECS
}

async fn bounded_json(response: reqwest::Response) -> Option<(axum::body::Bytes, Value)> {
    bounded_json_limit(response, MAX_BODY).await
}

async fn bounded_json_limit(
    mut response: reqwest::Response,
    limit: usize,
) -> Option<(axum::body::Bytes, Value)> {
    let status = response.status();
    if status != StatusCode::OK
        || response
            .content_length()
            .is_some_and(|len| len > limit as u64)
    {
        eprintln!("[netpulse-cluster] upstream HTTP {status}, body limit {limit}");
        return None;
    }
    let mut bytes = Vec::new();
    loop {
        let chunk = match response.chunk().await {
            Ok(Some(chunk)) => chunk,
            Ok(None) => break,
            Err(err) => {
                eprintln!("[netpulse-cluster] upstream stream error: {err}");
                return None;
            }
        };
        if bytes.len() + chunk.len() > limit {
            eprintln!("[netpulse-cluster] upstream body exceeds {limit} bytes");
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    let parsed = match serde_json::from_slice(&bytes) {
        Ok(value) => value,
        Err(err) => {
            eprintln!("[netpulse-cluster] invalid upstream JSON: {err}");
            return None;
        }
    };
    Some((bytes.into(), parsed))
}

async fn collect(client: &Client, backend: &Backend) -> Option<Snapshot> {
    let (_, readiness) = bounded_json(
        client
            .get(backend.origin.join("readyz").ok()?)
            .send()
            .await
            .ok()?,
    )
    .await?;
    if readiness.get("status")?.as_str()? != "ok" {
        return None;
    }
    let response = client
        .get(backend.origin.join("api/state").ok()?)
        .header("X-Auth", backend.token.clone())
        .send()
        .await
        .ok()?;
    let (bytes, value) = bounded_json(response).await?;
    let timestamp = value.get("ts")?.as_f64()?;
    source_is_fresh(timestamp).then_some(Snapshot {
        bytes,
        accepted: Instant::now(),
        source_timestamp: timestamp,
    })
}

async fn poll_backend(
    client: Client,
    backend: Backend,
    output: watch::Sender<Option<Arc<Snapshot>>>,
) {
    let mut ticks = tokio::time::interval(INTERVAL);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut consecutive_success = 0;
    loop {
        ticks.tick().await;
        let sample = tokio::time::timeout(DEADLINE, collect(&client, &backend))
            .await
            .ok()
            .flatten();
        if let Some(sample) = sample {
            consecutive_success = (consecutive_success + 1).min(2);
            if consecutive_success == 2 {
                output.send_replace(Some(Arc::new(sample)));
            }
        } else {
            consecutive_success = 0;
            output.send_replace(None);
        }
    }
}

async fn ready(State(cluster): State<Cluster>) -> Response {
    if cluster.selected().is_some() {
        health().await
    } else {
        private_response(
            StatusCode::SERVICE_UNAVAILABLE,
            Body::from(r#"{"status":"unavailable"}"#),
            None,
        )
    }
}

async fn health() -> Response {
    private_response(StatusCode::OK, Body::from(r#"{"status":"ok"}"#), None)
}

fn private_response(status: StatusCode, body: Body, backend: Option<&str>) -> Response {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(name) = backend {
        headers.insert(
            "x-netpulse-backend",
            HeaderValue::from_str(name).expect("known role"),
        );
    }
    response
}

async fn state(State(cluster): State<Cluster>, headers: HeaderMap) -> Response {
    if !cluster.authorized(&headers) {
        return private_response(
            StatusCode::UNAUTHORIZED,
            Body::from(r#"{"error":"unauthorized"}"#),
            None,
        );
    }
    match cluster.selected() {
        Some((backend, sample)) => private_response(
            StatusCode::OK,
            Body::from(sample.bytes.clone()),
            Some(backend),
        ),
        None => private_response(
            StatusCode::SERVICE_UNAVAILABLE,
            Body::from(r#"{"error":"no fresh backend"}"#),
            None,
        ),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let bind: SocketAddr = env::var("NETPULSE_CLUSTER_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8780".into())
        .parse()?;
    if !bind.ip().is_loopback() {
        return Err(
            "the HTTP listener must use loopback; use a TLS frontend for remote clients".into(),
        );
    }
    let token = env::var("NETPULSE_CLUSTER_CLIENT_TOKEN")?;
    if token.len() < 32 || token.len() > 256 || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err("NETPULSE_CLUSTER_CLIENT_TOKEN must contain 32–256 printable non-whitespace ASCII characters".into());
    }
    let primary = Backend::from_env("NETPULSE_CLUSTER_PRIMARY", "NETPULSE_CLUSTER_PRIMARY_TOKEN")?;
    let standby = Backend::from_env("NETPULSE_CLUSTER_STANDBY", "NETPULSE_CLUSTER_STANDBY_TOKEN")?;
    if primary.origin == standby.origin {
        return Err("primary and standby must use distinct origins".into());
    }
    let mut client = Client::builder()
        .no_proxy()
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(DEADLINE);
    if let Some(path) = env::var_os("NETPULSE_CLUSTER_CA") {
        let bundle = std::fs::read(path)?;
        let certificates = reqwest::Certificate::from_pem_bundle(&bundle)?;
        if certificates.is_empty() {
            return Err("NETPULSE_CLUSTER_CA contains no PEM certificates".into());
        }
        client = client.tls_built_in_root_certs(false);
        for certificate in certificates {
            client = client.add_root_certificate(certificate);
        }
    }
    let client = client.build()?;
    let listener = TcpListener::bind(bind).await?;
    let (primary_tx, primary_rx) = watch::channel(None);
    let (standby_tx, standby_rx) = watch::channel(None);
    let client_for_journal = client.clone();
    let workers = [
        tokio::spawn(poll_backend(client.clone(), primary, primary_tx)),
        tokio::spawn(poll_backend(client, standby, standby_tx)),
    ];
    let cluster = Cluster {
        primary: primary_rx,
        standby: standby_rx,
        token: token.into(),
    };
    let journal = journal::router(client_for_journal, cluster.clone())?;
    let app = Router::new()
        .route("/healthz", get(health))
        .route("/readyz", get(ready))
        .route("/api/state", get(state))
        .with_state(cluster)
        .merge(journal);
    println!("NetPulse cluster on {}", listener.local_addr()?);
    let result = axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await;
    for worker in workers {
        worker.abort();
        let _ = worker.await;
    }
    result?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_https_and_local_plaintext_origins_are_supported() {
        for url in [
            "https://node-a.example:443",
            "http://127.0.0.1:8770",
            "http://[::1]:8770",
        ] {
            assert!(validate_origin(url).is_ok(), "{url}");
        }
        for url in [
            "http://node-a.example",
            "http://192.0.2.1",
            "file:///tmp",
            "https://user:pass@node.example/",
            "https://node.example/api",
            "https://node.example/?token=x",
        ] {
            assert!(validate_origin(url).is_err(), "{url}");
        }
    }
}
