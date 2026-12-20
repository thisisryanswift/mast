//! Minimal ntfy-compatible publish endpoint that keeps alerts in memory.

use std::sync::{Arc, Mutex};

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use http::HeaderMap;
use serde::Serialize;
use serde_json::json;
use tokio::net::TcpListener;

use super::{TaskGuard, html_escape};

#[derive(Clone, Debug, Serialize)]
pub struct NtfyAlert {
    pub id: String,
    pub topic: String,
    pub title: Option<String>,
    pub message: String,
    pub priority: Option<String>,
    pub tags: Vec<String>,
    pub click: Option<String>,
    /// Whether an `Authorization` header was present (the value is never stored).
    pub authorized: bool,
    pub received_at: i64,
}

#[derive(Default)]
struct NtfyState {
    alerts: Mutex<Vec<NtfyAlert>>,
}

pub struct NtfyReceiver {
    pub base_url: String,
    state: Arc<NtfyState>,
    _task: TaskGuard,
}

impl NtfyReceiver {
    pub async fn start(listener: TcpListener) -> std::io::Result<Self> {
        let base_url = format!("http://{}", listener.local_addr()?);
        let state = Arc::new(NtfyState::default());
        let app = Router::new()
            .route("/", get(index))
            .route("/_demo/alerts", get(list))
            .route("/{topic}", post(publish).put(publish))
            .with_state(state.clone());
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(Self {
            base_url,
            state,
            _task: TaskGuard(task),
        })
    }

    pub fn alerts(&self) -> Vec<NtfyAlert> {
        self.state
            .alerts
            .lock()
            .map(|a| a.clone())
            .unwrap_or_default()
    }
}

fn header(headers: &HeaderMap, names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|name| headers.get(*name))
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

async fn publish(
    State(state): State<Arc<NtfyState>>,
    Path(topic): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let alert = NtfyAlert {
        id: mast_core::AuditEventId::new().to_string(),
        topic: topic.clone(),
        title: header(&headers, &["title", "x-title", "t"]),
        message: String::from_utf8_lossy(&body).into_owned(),
        priority: header(&headers, &["priority", "x-priority", "p"]),
        tags: header(&headers, &["tags", "x-tags", "ta"])
            .map(|t| {
                t.split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default(),
        click: header(&headers, &["click", "x-click"]),
        authorized: headers.contains_key(http::header::AUTHORIZATION),
        received_at: mast_core::now_ms(),
    };
    println!(
        "[demo-ntfy] {} | {} | {}",
        alert.topic,
        alert.title.as_deref().unwrap_or("(no title)"),
        alert.click.as_deref().unwrap_or("")
    );
    let response = json!({
        "id": alert.id, "time": alert.received_at / 1000, "event": "message",
        "topic": topic, "message": alert.message,
    });
    if let Ok(mut alerts) = state.alerts.lock() {
        alerts.push(alert);
    }
    Json(response).into_response()
}

async fn list(State(state): State<Arc<NtfyState>>) -> Response {
    let alerts = state.alerts.lock().map(|a| a.clone()).unwrap_or_default();
    Json(json!({ "count": alerts.len(), "alerts": alerts })).into_response()
}

async fn index(State(state): State<Arc<NtfyState>>) -> Html<String> {
    let alerts = state.alerts.lock().map(|a| a.clone()).unwrap_or_default();
    let rows: String = alerts
        .iter()
        .rev()
        .map(|a| {
            let click = a
                .click
                .as_deref()
                .map(|c| format!("<a href=\"{0}\">{0}</a>", html_escape(c)))
                .unwrap_or_default();
            format!(
                "<article><h3>{}</h3><pre>{}</pre><p>topic <code>{}</code> · priority {} · {}</p></article>",
                html_escape(a.title.as_deref().unwrap_or("(no title)")),
                html_escape(&a.message),
                html_escape(&a.topic),
                html_escape(a.priority.as_deref().unwrap_or("-")),
                click
            )
        })
        .collect();
    Html(format!(
        "<!doctype html><html><head><meta charset=utf-8><meta http-equiv=refresh content=3>\
         <title>MAST demo ntfy alerts</title><style>body{{font-family:system-ui;max-width:48rem;margin:2rem auto;padding:0 1rem}}\
         article{{border:1px solid #ccc;border-radius:8px;padding:0 1rem;margin:1rem 0}}pre{{white-space:pre-wrap}}</style></head>\
         <body><h1>Demo ntfy receiver</h1><p>{} alert(s). JSON feed: <a href=\"/_demo/alerts\">/_demo/alerts</a>. Auto-refreshes every 3s.</p>{}</body></html>",
        alerts.len(),
        if rows.is_empty() {
            "<p><em>No alerts yet.</em></p>".to_owned()
        } else {
            rows
        }
    ))
}
