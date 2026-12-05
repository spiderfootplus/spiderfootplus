//! Shared HTTP client with per-host politeness. One client per scan, so
//! connection pools are reused across all modules instead of each module
//! opening its own sockets (the legacy fetch helper did the latter).
//!
//! Every request (`get`, `get_json`, `get_bytes`, `send`) takes a slot from
//! its host's limit, so raising module concurrency never means more
//! simultaneous requests to one host. A data source that answers 429 or 503
//! is asked again after its `Retry-After` (or a short backoff), and bodies
//! are read up to a size cap.

use crate::config::GlobalConfig;
use crate::scope::ScopeRules;
use dashmap::DashMap;
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{OnceCell, OwnedSemaphorePermit, Semaphore};

/// One cached GET: filled once, by whichever caller asks first.
type CachedFetch = OnceCell<Result<Response, String>>;

/// Most distinct URLs kept by [`HttpClient::get_cached`] in one scan; later
/// URLs are fetched without caching.
const CACHE_ENTRIES: usize = 4096;

/// Longest wait honoured from a `Retry-After` header.
const MAX_RETRY_WAIT: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct HttpClient {
    inner: reqwest::Client,
    /// The same client, except that it hands back a redirect instead of
    /// following it.
    no_redirect: reqwest::Client,
    per_host: Arc<DashMap<String, Arc<Semaphore>>>,
    per_host_limit: usize,
    retries: u32,
    max_body: usize,
    /// Single-flight cache for pages several modules read (a host's root
    /// page): the first caller fetches, everyone else shares the result.
    cache: Arc<DashMap<String, Arc<CachedFetch>>>,
    /// Set when the scan's scope names addresses: connections are checked
    /// against it after name resolution.
    guard: Option<Arc<Guard>>,
}

/// Keeps connections inside the scan scope.
struct Guard {
    rules: ScopeRules,
    /// Hosts refused because they resolve only to out-of-scope addresses.
    refused: Arc<Mutex<BTreeSet<String>>>,
}

impl Guard {
    async fn addrs(&self, host: &str, port: u16) -> anyhow::Result<Vec<SocketAddr>> {
        let found: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
        let kept: Vec<SocketAddr> = found
            .iter()
            .copied()
            .filter(|a| !self.rules.blocks_ip(a.ip()))
            .collect();
        if kept.is_empty() && !found.is_empty() {
            self.refused.lock().unwrap().insert(host.to_lowercase());
            return Err(crate::scope::OutOfScope(format!(
                "{host} resolves only to addresses outside the scan scope"
            ))
            .into());
        }
        Ok(kept)
    }
}

struct ScopedResolver(Arc<Guard>);

impl reqwest::dns::Resolve for ScopedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let guard = self.0.clone();
        Box::pin(async move {
            let addrs = guard
                .addrs(name.as_str(), 0)
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub final_url: String,
}

impl HttpClient {
    pub fn new(cfg: &GlobalConfig) -> anyhow::Result<Self> {
        Self::scoped(cfg, ScopeRules::default(), Default::default())
    }

    /// A client that refuses connections to addresses outside `scope`,
    /// recording refused hosts in `refused`. (Requests through a proxy are not
    /// checked: the proxy picks the address.)
    pub fn scoped(
        cfg: &GlobalConfig,
        scope: ScopeRules,
        refused: Arc<Mutex<BTreeSet<String>>>,
    ) -> anyhow::Result<Self> {
        let guard = scope.limits_addresses().then(|| {
            Arc::new(Guard {
                rules: scope,
                refused,
            })
        });
        let build = |redirects: reqwest::redirect::Policy| -> anyhow::Result<reqwest::Client> {
            let mut b = reqwest::Client::builder()
                .user_agent(cfg.user_agent.clone())
                .timeout(Duration::from_secs(cfg.http_timeout_secs))
                .connect_timeout(Duration::from_secs(10))
                .redirect(redirects)
                .danger_accept_invalid_certs(true);
            if let Some(p) = &cfg.proxy {
                b = b.proxy(reqwest::Proxy::all(p)?);
            }
            if let Some(g) = &guard {
                b = b.dns_resolver(Arc::new(ScopedResolver(g.clone())));
            }
            Ok(b.build()?)
        };
        Ok(Self {
            inner: build(reqwest::redirect::Policy::limited(5))?,
            no_redirect: build(reqwest::redirect::Policy::none())?,
            per_host: Arc::new(DashMap::new()),
            per_host_limit: cfg.per_host_limit.max(1),
            retries: cfg.http_retries,
            max_body: cfg.max_body_bytes.max(1024),
            cache: Arc::new(DashMap::new()),
            guard,
        })
    }

    /// Addresses to open a raw connection to `host:port`, minus any outside
    /// the scan scope. Modules that connect without HTTP (TLS, banners)
    /// use this instead of resolving the name themselves.
    pub async fn connect_addrs(&self, host: &str, port: u16) -> anyhow::Result<Vec<SocketAddr>> {
        match &self.guard {
            Some(g) => g.addrs(host, port).await,
            None => Ok(tokio::net::lookup_host((host, port)).await?.collect()),
        }
    }

    pub fn raw(&self) -> &reqwest::Client {
        &self.inner
    }

    async fn permit(&self, url: &reqwest::Url) -> Option<OwnedSemaphorePermit> {
        let host = url.host_str()?.to_ascii_lowercase();
        let sem = self
            .per_host
            .entry(host)
            .or_insert_with(|| Arc::new(Semaphore::new(self.per_host_limit)))
            .clone();
        sem.acquire_owned().await.ok()
    }

    /// Send a request under its host's limit, asking again (up to the
    /// configured retries) when the server answers 429 or 503. The host slot
    /// is released while waiting to retry, and otherwise held (returned with
    /// the response) until the caller has read the body.
    async fn execute(
        &self,
        req: reqwest::Request,
    ) -> anyhow::Result<(reqwest::Response, Option<OwnedSemaphorePermit>)> {
        self.execute_on(&self.inner, req).await
    }

    async fn execute_on(
        &self,
        client: &reqwest::Client,
        req: reqwest::Request,
    ) -> anyhow::Result<(reqwest::Response, Option<OwnedSemaphorePermit>)> {
        let mut attempt = 0u32;
        let mut req = req;
        loop {
            // A request with a streaming body cannot be replayed.
            let again = if attempt < self.retries {
                req.try_clone()
            } else {
                None
            };
            let permit = self.permit(req.url()).await;
            let resp = client.execute(req).await?;
            let status = resp.status().as_u16();
            let Some(next) = again.filter(|_| status == 429 || status == 503) else {
                return Ok((resp, permit));
            };
            drop(permit);
            let wait = retry_after(&resp).unwrap_or_else(|| backoff(attempt));
            // Without the query string: some services take an API key there.
            let mut shown = next.url().clone();
            shown.set_query(None);
            tracing::debug!(url = %shown, status, ?wait, "retrying");
            drop(resp);
            tokio::time::sleep(wait).await;
            attempt += 1;
            req = next;
        }
    }

    /// GET a URL, returning the body as text (lossy for binary).
    pub async fn get(&self, url: &str) -> anyhow::Result<Response> {
        let req = self.inner.get(url).build()?;
        let (r, _permit) = self.execute(req).await?;
        self.to_response(r).await
    }

    /// GET a URL's raw bytes (for binary content such as icons): status and
    /// body, the body capped like every other.
    pub async fn get_bytes(&self, url: &str) -> anyhow::Result<(u16, Vec<u8>)> {
        let req = self.inner.get(url).build()?;
        let (r, _permit) = self.execute(req).await?;
        let status = r.status().as_u16();
        Ok((status, self.read_body(r).await?))
    }

    /// GET a URL once per scan. Concurrent and later callers asking for the
    /// same URL, or for the URL a previous fetch redirected to, get the same
    /// response (or the same error) without another request.
    pub async fn get_cached(&self, url: &str) -> anyhow::Result<Response> {
        if self.cache.len() >= CACHE_ENTRIES && !self.cache.contains_key(url) {
            return self.get(url).await;
        }
        let cell = self.cache.entry(url.to_string()).or_default().clone();
        let r = cell
            .get_or_init(|| async { self.get(url).await.map_err(|e| e.to_string()) })
            .await
            .clone();
        if let Ok(resp) = &r {
            if resp.final_url != url && self.cache.len() < CACHE_ENTRIES {
                let alias = self
                    .cache
                    .entry(resp.final_url.clone())
                    .or_default()
                    .clone();
                let _ = alias.set(r.clone());
            }
        }
        r.map_err(|e| anyhow::anyhow!(e))
    }

    pub async fn get_json<T: serde::de::DeserializeOwned>(&self, url: &str) -> anyhow::Result<T> {
        let req = self.inner.get(url).build()?;
        let (r, _permit) = self.execute(req).await?;
        let r = r.error_for_status()?;
        let body = self.read_body(r).await?;
        Ok(serde_json::from_slice(&body)?)
    }

    /// Send a request built with [`HttpClient::raw`], under the same host
    /// limit and retry rules as `get`.
    pub async fn send(&self, req: reqwest::RequestBuilder) -> anyhow::Result<Response> {
        let (r, _permit) = self.execute(req.build()?).await?;
        self.to_response(r).await
    }

    /// Like [`HttpClient::send`], but a redirect is returned as the answer
    /// (its status and `Location` header) instead of being followed. The
    /// proxy, scope and host limit apply as usual.
    pub async fn send_no_redirect(&self, req: reqwest::RequestBuilder) -> anyhow::Result<Response> {
        let (r, _permit) = self.execute_on(&self.no_redirect, req.build()?).await?;
        self.to_response(r).await
    }

    /// Read a body up to the size cap. Anything past the cap is dropped.
    async fn read_body(&self, mut r: reqwest::Response) -> anyhow::Result<Vec<u8>> {
        let mut buf: Vec<u8> = Vec::with_capacity(
            r.content_length()
                .map_or(8 * 1024, |n| n.min(self.max_body as u64) as usize),
        );
        while let Some(chunk) = r.chunk().await? {
            let room = self.max_body - buf.len();
            if chunk.len() >= room {
                buf.extend_from_slice(&chunk[..room]);
                break;
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(buf)
    }

    async fn to_response(&self, r: reqwest::Response) -> anyhow::Result<Response> {
        let status = r.status().as_u16();
        let final_url = r.url().to_string();
        let headers = r
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
            .collect();
        // A body that fails to read or decompress (a truncated or malformed
        // compressed stream, or a connection dropped mid-body) must not sink
        // the whole response: we already have the status and headers, so keep
        // them and treat the body as empty rather than erroring the module.
        let body = match self.read_body(r).await {
            Ok(bytes) => match String::from_utf8(bytes) {
                Ok(s) => s,
                Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
            },
            Err(_) => String::new(),
        };
        Ok(Response {
            status,
            headers,
            body,
            final_url,
        })
    }
}

/// The wait a 429/503 response asks for, in seconds (HTTP dates are not
/// worth parsing here), capped.
fn retry_after(r: &reqwest::Response) -> Option<Duration> {
    let secs: u64 = r
        .headers()
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()?;
    Some(Duration::from_secs(secs).min(MAX_RETRY_WAIT))
}

/// 0.5s, 1s, 2s, ... with up to 25% jitter, so modules retrying together
/// don't hit the source in step.
fn backoff(attempt: u32) -> Duration {
    let base = 500u64 << attempt.min(6);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let jitter = nanos % (base / 4 + 1);
    Duration::from_millis(base + jitter).min(MAX_RETRY_WAIT)
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        let n = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&n))
            .map(|(_, v)| v.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A local HTTP server answering each connection with the next of
    /// `replies` (the last one repeats). Returns its base URL and a hit count.
    async fn serve(replies: Vec<String>) -> (String, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let n = h.fetch_add(1, Ordering::SeqCst);
                let reply = replies[n.min(replies.len() - 1)].clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock.write_all(reply.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (format!("http://{addr}"), hits)
    }

    fn reply(status: &str, extra: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}",
            body.len()
        )
    }

    #[tokio::test]
    async fn retries_a_rate_limited_request_after_retry_after() {
        let (base, hits) = serve(vec![
            reply("429 Too Many Requests", "Retry-After: 0\r\n", ""),
            reply("200 OK", "", "fine"),
        ])
        .await;
        let http = HttpClient::new(&GlobalConfig::default()).unwrap();
        let r = http.get(&format!("{base}/x")).await.unwrap();
        assert_eq!((r.status, r.body.as_str()), (200, "fine"));
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn gives_up_after_the_configured_retries() {
        let (base, hits) = serve(vec![reply(
            "503 Service Unavailable",
            "Retry-After: 0\r\n",
            "",
        )])
        .await;
        let cfg = GlobalConfig {
            http_retries: 1,
            ..Default::default()
        };
        let http = HttpClient::new(&cfg).unwrap();
        let r = http
            .send(http.raw().get(format!("{base}/x")))
            .await
            .unwrap();
        assert_eq!(r.status, 503);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn bodies_are_capped() {
        let big = "a".repeat(5000);
        let (base, _) = serve(vec![reply("200 OK", "", &big)]).await;
        let cfg = GlobalConfig {
            max_body_bytes: 1024,
            ..Default::default()
        };
        let http = HttpClient::new(&cfg).unwrap();
        let r = http.get(&format!("{base}/big")).await.unwrap();
        assert_eq!(r.body.len(), 1024);
        let (status, bytes) = http.get_bytes(&format!("{base}/big")).await.unwrap();
        assert_eq!((status, bytes.len()), (200, 1024));
    }

    #[tokio::test]
    async fn one_host_gets_at_most_the_per_host_limit_at_once() {
        // A server that holds each request 200ms and records peak concurrency.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let now = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let (n2, p2) = (now.clone(), peak.clone());
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let (n, p) = (n2.clone(), p2.clone());
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let cur = n.fetch_add(1, Ordering::SeqCst) + 1;
                    p.fetch_max(cur, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    n.fetch_sub(1, Ordering::SeqCst);
                    let _ = sock.write_all(reply("200 OK", "", "ok").as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        let cfg = GlobalConfig {
            per_host_limit: 2,
            ..Default::default()
        };
        let http = HttpClient::new(&cfg).unwrap();
        let base = format!("http://{addr}");
        let calls = (0..6).map(|i| {
            let http = http.clone();
            let url = format!("{base}/{i}");
            async move {
                // Mix the request paths: plain GETs and built requests.
                if i % 2 == 0 {
                    http.get(&url).await.map(|r| r.status)
                } else {
                    http.send(http.raw().get(url)).await.map(|r| r.status)
                }
            }
        });
        for r in futures::future::join_all(calls).await {
            assert_eq!(r.unwrap(), 200);
        }
        assert_eq!(peak.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn backoff_grows_and_is_capped() {
        assert!(backoff(0) >= Duration::from_millis(500));
        assert!(backoff(0) < Duration::from_millis(700));
        assert!(backoff(2) >= Duration::from_millis(2000));
        assert!(backoff(20) <= MAX_RETRY_WAIT);
    }
}
