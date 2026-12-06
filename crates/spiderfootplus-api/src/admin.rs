//! Routes for whoever runs the server: what it is running with, named API
//! tokens, and monitor run history and test alerts.

use super::{err, AppState};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension, Json,
};
use serde::Deserialize;
use uuid::Uuid;

/// Who is calling, as the auth layer worked it out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Caller {
    /// The server runs with `--no-auth`: anyone who can reach it.
    Open,
    /// The server's own token (printed by `serve`).
    Admin,
    /// A named token made on the Settings page.
    Named { read_only: bool },
}

impl Caller {
    /// How `GET /api/server` names the caller, so a client can tell what it
    /// may do: `admin`, `full`, `read_only` or `open`.
    pub fn as_str(self) -> &'static str {
        match self {
            Caller::Open => "open",
            Caller::Admin => "admin",
            Caller::Named { read_only: false } => "full",
            Caller::Named { read_only: true } => "read_only",
        }
    }
}

/// Compare two secrets in a time that does not depend on where they differ.
pub(crate) fn same_secret(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A proxy URL with any user name and password replaced by `***`.
fn masked_proxy(p: &str) -> String {
    match p.split_once("://") {
        Some((scheme, rest)) => match rest.rsplit_once('@') {
            Some((_, host)) => format!("{scheme}://***@{host}"),
            None => p.to_string(),
        },
        None => p.to_string(),
    }
}

/// GET /api/server: what this server runs with, for its Settings page, and
/// who is asking.
pub(crate) async fn server_info(
    State(st): State<AppState>,
    Extension(caller): Extension<Caller>,
) -> Response {
    let s = &st.scanner;
    let metas = s.registry.metas();
    let keyed: Vec<_> = metas.iter().filter(|m| m.needs_api_key()).collect();
    let keys_set = keyed.iter().filter(|m| s.has_api_key(&m.name)).count();
    let scans = s.store.list_scans().await.map(|v| v.len()).unwrap_or(0);
    let monitors = s.store.monitors().await.unwrap_or_default();
    let tokens = s.store.api_tokens().await.unwrap_or_default();
    let health = s.store.last_health().await.ok().flatten();
    let now = std::time::SystemTime::now();
    let uptime = now
        .duration_since(st.started)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Json(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_secs": uptime,
        "url": st.url,
        "auth": if st.token.is_some() { "token" } else { "off" },
        "caller": caller.as_str(),
        "tokens": {
            "total": tokens.len(),
            "read_only": tokens.iter().filter(|t| t.read_only).count(),
        },
        "database": spiderfootplus_core::store::database_label(&s.cfg.database),
        "proxy": s.cfg.proxy.as_deref().map(masked_proxy),
        "modules": metas.len(),
        "keyed_modules": keyed.len(),
        "keys_set": keys_set,
        "scans": scans,
        "monitors": {
            "total": monitors.len(),
            "enabled": monitors.iter().filter(|m| m.enabled).count(),
        },
        "health_checked": health.map(|(at, _)| at.to_rfc3339()),
    }))
    .into_response()
}

/// Managing tokens takes the server's own token: a named token cannot make
/// or revoke tokens, and with `--no-auth` there is nothing for them to guard.
/// The refusal, if the caller may not.
fn not_token_admin(caller: Caller) -> Option<Response> {
    match caller {
        Caller::Admin => None,
        Caller::Open => Some(err(
            StatusCode::CONFLICT,
            "this server runs with --no-auth, so tokens would not be checked; restart it without --no-auth",
        )),
        Caller::Named { .. } => Some(err(
            StatusCode::FORBIDDEN,
            "only the server's own token (printed by `spiderfootplus serve`) can manage tokens",
        )),
    }
}

/// GET /api/tokens
pub(crate) async fn list_tokens(
    State(st): State<AppState>,
    Extension(caller): Extension<Caller>,
) -> Response {
    if let Some(r) = not_token_admin(caller) {
        return r;
    }
    match st.scanner.store.api_tokens().await {
        Ok(v) => Json(v).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
pub(crate) struct NewToken {
    name: String,
    /// Read-only unless asked otherwise: the safer default for a shared token.
    #[serde(default = "read_only_default")]
    read_only: bool,
}

fn read_only_default() -> bool {
    true
}

/// POST /api/tokens {name, read_only}: the token is in the answer, once.
pub(crate) async fn create_token(
    State(st): State<AppState>,
    Extension(caller): Extension<Caller>,
    Json(body): Json<NewToken>,
) -> Response {
    if let Some(r) = not_token_admin(caller) {
        return r;
    }
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 60 || name.chars().any(char::is_control) {
        return err(
            StatusCode::BAD_REQUEST,
            "name must be 1-60 printable characters",
        );
    }
    match st
        .scanner
        .store
        .create_api_token(name, body.read_only)
        .await
    {
        Ok((token, rec)) => {
            let mut v = serde_json::to_value(&rec).unwrap_or_default();
            v["token"] = serde_json::Value::String(token);
            (StatusCode::CREATED, Json(v)).into_response()
        }
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// DELETE /api/tokens/{id}
pub(crate) async fn delete_token(
    State(st): State<AppState>,
    Extension(caller): Extension<Caller>,
    Path(id): Path<Uuid>,
) -> Response {
    if let Some(r) = not_token_admin(caller) {
        return r;
    }
    match st.scanner.store.delete_api_token(id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => err(StatusCode::NOT_FOUND, "no such token"),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// GET /api/monitors/{id}/runs: the monitor's runs, newest first.
pub(crate) async fn monitor_runs(State(st): State<AppState>, Path(id): Path<Uuid>) -> Response {
    match st.scanner.store.monitor(id).await {
        Ok(Some(_)) => {}
        Ok(None) => return err(StatusCode::NOT_FOUND, "no such monitor"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
    match st.scanner.store.monitor_runs(id, 100).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// POST /api/monitors/{id}/test: send a sample alert to the monitor's webhook.
pub(crate) async fn test_monitor(State(st): State<AppState>, Path(id): Path<Uuid>) -> Response {
    let m = match st.scanner.store.monitor(id).await {
        Ok(Some(m)) => m,
        Ok(None) => return err(StatusCode::NOT_FOUND, "no such monitor"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if m.webhook.is_none() {
        return err(
            StatusCode::BAD_REQUEST,
            "this monitor has no webhook; add one first",
        );
    }
    let link = st
        .url
        .as_ref()
        .map(|u| format!("{}/#/monitors", u.trim_end_matches('/')));
    match spiderfootplus_core::monitor::test_alert(&m, link).await {
        Ok(()) => Json(serde_json::json!({"delivered": true})).into_response(),
        Err(e) => err(
            StatusCode::BAD_GATEWAY,
            format!("the webhook did not accept the test alert: {e:#}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_compare_whole() {
        assert!(same_secret("abc123", "abc123"));
        assert!(!same_secret("abc123", "abc124"));
        assert!(!same_secret("abc123", "abc12"));
        assert!(!same_secret("", "x"));
    }

    #[test]
    fn callers_are_named_for_clients() {
        assert_eq!(Caller::Admin.as_str(), "admin");
        assert_eq!(Caller::Open.as_str(), "open");
        assert_eq!(Caller::Named { read_only: false }.as_str(), "full");
        assert_eq!(Caller::Named { read_only: true }.as_str(), "read_only");
    }

    #[tokio::test]
    async fn server_info_says_who_is_asking() {
        use spiderfootplus_core::{GlobalConfig, ModuleRegistry, Scanner, Store};
        let store = Store::open_for_tests().await.unwrap();
        let scanner = Scanner::new(GlobalConfig::default(), store, ModuleRegistry::new());
        let st = AppState::new(
            std::sync::Arc::new(scanner),
            Some(std::sync::Arc::new("own-token".into())),
            None,
        );
        for (caller, want) in [
            (Caller::Admin, "admin"),
            (Caller::Named { read_only: false }, "full"),
            (Caller::Named { read_only: true }, "read_only"),
        ] {
            let res = server_info(State(st.clone()), Extension(caller)).await;
            assert_eq!(res.status(), StatusCode::OK);
            let body = axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap();
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(v["caller"], want);
            assert_eq!(v["auth"], "token");
        }
    }

    #[test]
    fn proxy_passwords_are_hidden() {
        assert_eq!(
            masked_proxy("socks5://user:pw@127.0.0.1:9050"),
            "socks5://***@127.0.0.1:9050"
        );
        assert_eq!(
            masked_proxy("http://127.0.0.1:8080"),
            "http://127.0.0.1:8080"
        );
    }
}
