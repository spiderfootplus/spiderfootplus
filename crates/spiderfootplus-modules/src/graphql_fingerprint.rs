//! GraphQL engine fingerprinting. A GraphQL server rarely advertises which
//! implementation it runs, yet the implementation decides which engine-specific
//! weaknesses, query-cost controls and default behaviours apply. This module
//! confirms a GraphQL endpoint with a minimal query, then sends two deliberately
//! malformed queries and matches the resulting error wording against a table of
//! signatures that are distinctive to one implementation. It names an engine
//! only on a high-confidence match; when it cannot tell, it reports just that a
//! GraphQL endpoint is present rather than guessing. Read-only: it sends a few
//! small queries and reads the replies; it never mutates data.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

/// Paths a GraphQL endpoint is commonly served from.
const PATHS: &[&str] = &[
    "/graphql",
    "/api/graphql",
    "/v1/graphql",
    "/graphql/v1",
    "/query",
    "/gql",
];

/// Minimal valid query: a conformant server echoes the root type name.
const CONFIRM: &str = r#"{"query":"{__typename}"}"#;
/// A field that will not exist, to elicit an engine-specific "unknown field" error.
const BAD_FIELD: &str = r#"{"query":"{zzFieldThatDoesNotExist9x}"}"#;
/// A request with no query string, to elicit an engine-specific "missing query" error.
const NO_QUERY: &str = "{}";

/// Signatures that are distinctive to a single GraphQL implementation. Order
/// matters: implementation-specific error *codes* are checked before wording
/// that a wrapper may inherit from the reference library underneath it.
const SIGNATURES: &[(&str, &str)] = &[
    // Apollo Server stamps its own error codes into `extensions`.
    ("GRAPHQL_VALIDATION_FAILED", "Apollo Server"),
    ("GRAPHQL_PARSE_FAILED", "Apollo Server"),
    ("PersistedQueryNotFound", "Apollo Server"),
    // Hasura's default query root type name appears in its field errors.
    ("query_root", "Hasura"),
    // Sangria (Scala) has a fixed validation-failure preamble.
    ("Query does not pass validation. Violations", "Sangria"),
    // Ariadne (Python) rejects a non-string / missing query with this exact text.
    ("The query must be a string.", "Ariadne"),
    // express-graphql (the reference JavaScript HTTP layer) with no query.
    ("Must provide query string", "graphql-js (express-graphql)"),
    // WPGraphQL (WordPress) rejects a request with neither query nor queryId.
    ("GraphQL Request must include at least one", "WPGraphQL"),
    // graphql-ruby phrases unknown-field errors with this contraction.
    ("doesn't exist on type", "graphql-ruby"),
];

/// Match the combined probe output against the signature table. Returns the
/// engine name only on a distinctive substring match.
fn fingerprint_engine(combined: &str) -> Option<&'static str> {
    SIGNATURES
        .iter()
        .find(|(needle, _)| combined.contains(needle))
        .map(|(_, engine)| *engine)
}

/// Is this body a GraphQL reply? Requires a JSON object that either echoes the
/// `__typename` we asked for, or carries an `errors` envelope with wording that
/// only a GraphQL engine produces — so an unrelated JSON API is not mistaken
/// for one.
fn is_graphql_response(body: &str) -> bool {
    let b = body.trim_start();
    if !b.starts_with('{') {
        return false;
    }
    if b.contains("__typename") {
        return true;
    }
    if !b.contains("\"errors\"") {
        return false;
    }
    const ERR_MARKERS: &[&str] = &[
        "Cannot query field",
        "Syntax Error",
        "query_root",
        "must be a string",
        "doesn't exist on type",
        "GRAPHQL_",
        "Must provide query string",
        "GraphQL Request must include",
        "does not pass validation",
        "to query \"__",
    ];
    ERR_MARKERS.iter().any(|m| b.contains(m))
}

#[derive(Default)]
pub struct GraphqlFingerprint;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "graphql_fingerprint",
        summary: "Find GraphQL endpoints and identify the engine behind them from distinctive error signatures",
        categories: ["Crawling and Scanning"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["LINKED_URL_INTERNAL"],
        produced: ["SOFTWARE_USED"],
        options: [],
        source: "The target's own web hosts"
    }
});

impl GraphqlFingerprint {
    /// POST a GraphQL body to `url` and return the response body, or None on error.
    async fn probe(&self, ctx: &ModuleCtx, url: &str, payload: &'static str) -> Option<String> {
        let req = ctx
            .http
            .raw()
            .post(url)
            .header("Content-Type", "application/json")
            .body(payload);
        ctx.http.send(req).await.ok().map(|r| r.body)
    }
}

#[async_trait]
impl Module for GraphqlFingerprint {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Ok(u) = url::Url::parse(event.data.trim()) else {
            return Ok(());
        };
        if u.path() != "/" || u.query().is_some() {
            return Ok(());
        }
        let Some(host) = u.host_str() else {
            return Ok(());
        };
        if !ctx.first_time(host) {
            return Ok(());
        }
        let base = match u.port() {
            Some(p) => format!("{}://{}:{p}", u.scheme(), host),
            None => format!("{}://{}", u.scheme(), host),
        };

        for path in PATHS {
            if ctx.is_cancelled() {
                break;
            }
            let url = format!("{base}{path}");
            if !ctx.url_in_scope(&url) {
                continue;
            }
            let Some(confirm) = self.probe(ctx, &url, CONFIRM).await else {
                continue;
            };
            if !is_graphql_response(&confirm) {
                continue;
            }

            // Confirmed GraphQL endpoint. Elicit error wording to fingerprint it.
            let bad = self.probe(ctx, &url, BAD_FIELD).await.unwrap_or_default();
            let none = self.probe(ctx, &url, NO_QUERY).await.unwrap_or_default();
            let combined = format!("{confirm}\n{bad}\n{none}");
            let engine = fingerprint_engine(&combined);

            ctx.emit("SOFTWARE_USED", "GraphQL", event).await;
            if let Some(engine) = engine {
                ctx.emit("SOFTWARE_USED", engine.to_string(), event).await;
            }
            // One GraphQL endpoint per host is enough to identify the stack.
            break;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirms_typename_echo() {
        assert!(is_graphql_response(r#"{"data":{"__typename":"Query"}}"#));
    }

    #[test]
    fn confirms_graphql_error_envelope() {
        assert!(is_graphql_response(
            r#"{"errors":[{"message":"Cannot query field \"x\" on type \"Query\"."}]}"#
        ));
    }

    #[test]
    fn rejects_non_graphql_json() {
        // A plain JSON API error is not a GraphQL reply.
        assert!(!is_graphql_response(
            r#"{"error":"not found","status":404}"#
        ));
        // A non-JSON body (e.g. an HTML 404 page) is not a GraphQL reply.
        assert!(!is_graphql_response("<!DOCTYPE html><title>404</title>"));
        // An errors envelope without any GraphQL-specific wording is not enough.
        assert!(!is_graphql_response(r#"{"errors":["rate limited"]}"#));
    }

    #[test]
    fn fingerprints_apollo_over_generic_js() {
        // Apollo is built on graphql-js, so its reply contains both the generic
        // "Cannot query field" and its own code — the code must win.
        let body = r#"{"errors":[{"message":"Cannot query field \"zz\" on type \"Query\".","extensions":{"code":"GRAPHQL_VALIDATION_FAILED"}}]}"#;
        assert_eq!(fingerprint_engine(body), Some("Apollo Server"));
    }

    #[test]
    fn fingerprints_distinctive_engines() {
        assert_eq!(
            fingerprint_engine(
                r#"{"errors":[{"message":"field 'zz' not found in type: 'query_root'"}]}"#
            ),
            Some("Hasura")
        );
        assert_eq!(
            fingerprint_engine("Query does not pass validation. Violations:"),
            Some("Sangria")
        );
        assert_eq!(
            fingerprint_engine(r#"{"errors":[{"message":"The query must be a string."}]}"#),
            Some("Ariadne")
        );
        assert_eq!(
            fingerprint_engine(r#"{"errors":[{"message":"Must provide query string."}]}"#),
            Some("graphql-js (express-graphql)")
        );
        assert_eq!(
            fingerprint_engine(
                r#"{"errors":[{"message":"Field 'zz' doesn't exist on type 'Query'"}]}"#
            ),
            Some("graphql-ruby")
        );
    }

    #[test]
    fn no_signature_returns_none() {
        // A GraphQL endpoint whose errors carry no distinctive wording is left
        // unnamed rather than guessed.
        assert_eq!(
            fingerprint_engine(r#"{"data":{"__typename":"Query"}}"#),
            None
        );
    }
}
