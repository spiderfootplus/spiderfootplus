//! Shared code for modules that ask a third-party API with the operator's own
//! key: the key check, the request, and how a list of names becomes events.
//! Not a module itself.

use serde_json::Value;
use spiderfootplus_core::{Event, ModuleCtx};
use std::net::IpAddr;

/// The operator's key for this module, empty when none is set.
pub(crate) fn key(ctx: &ModuleCtx) -> &str {
    ctx.opt("api_key").unwrap_or("").trim()
}

/// Opt the module out of the scan when no key is set, naming the command
/// that sets one.
pub(crate) fn require_key(ctx: &ModuleCtx, source: &str, module: &str) -> anyhow::Result<()> {
    if key(ctx).is_empty() {
        anyhow::bail!("no {source} API key set (spiderfootplus keys set {module})");
    }
    Ok(())
}

/// The API base URL without a trailing slash.
pub(crate) fn base<'a>(ctx: &'a ModuleCtx, default: &'a str) -> &'a str {
    ctx.opt("api_base")
        .filter(|b| !b.trim().is_empty())
        .unwrap_or(default)
        .trim()
        .trim_end_matches('/')
}

/// When this module's next request of the scan may go out.
#[derive(Default)]
struct Pace(std::sync::Mutex<Option<tokio::time::Instant>>);

/// Keep this module's requests at least `delay_ms` apart, to stay inside the
/// source's rate limit. The first request of a scan goes out at once; each
/// later one waits only for what is left of the gap.
pub(crate) async fn pause(ctx: &ModuleCtx, default_ms: usize) {
    let gap = std::time::Duration::from_millis(ctx.opt_usize("delay_ms", default_ms) as u64);
    if gap.is_zero() {
        return;
    }
    let pace = ctx.state::<Pace>();
    let at = {
        let mut next = pace.0.lock().unwrap();
        let now = tokio::time::Instant::now();
        let at = next.map_or(now, |t| t.max(now));
        *next = Some(at + gap);
        at
    };
    tokio::time::sleep_until(at).await;
}

/// `msg` with the key taken out. Some services take the key in the query
/// string, and a transport error quotes the URL.
pub(crate) fn redact(msg: &str, key: &str) -> String {
    if key.len() < 4 {
        return msg.to_string();
    }
    msg.replace(key, "***")
}

/// GET `url` with `headers` and read the answer as JSON.
///
/// `Ok(None)` when the source has no record (404). A refused key, a used-up
/// quota, an outage or an answer that is not JSON is an error naming the
/// source, so it is recorded against the module instead of reading as
/// "nothing found". The key never appears in the error.
pub(crate) async fn ask(
    ctx: &ModuleCtx,
    source: &str,
    url: &str,
    headers: &[(&str, &str)],
) -> anyhow::Result<Option<Value>> {
    let key = key(ctx);
    let mut req = ctx.http.raw().get(url).header("Accept", "application/json");
    for (name, value) in headers {
        if !value.is_empty() {
            req = req.header(*name, *value);
        }
    }
    let res = ctx
        .http
        .send(req)
        .await
        .map_err(|e| anyhow::anyhow!("{}", redact(&format!("{e:#}"), key)));
    if let Ok(r) = &res {
        match r.status {
            401 | 403 => anyhow::bail!(
                "{source} refused the API key for this lookup (HTTP {}); check the key and what its plan covers",
                r.status
            ),
            402 => anyhow::bail!("{source} quota is used up (HTTP 402)"),
            _ => {}
        }
    }
    let Some(r) = crate::source_answer(source, res)? else {
        return Ok(None);
    };
    match serde_json::from_str::<Value>(&r.body) {
        Ok(v) => Ok(Some(v)),
        Err(_) => anyhow::bail!("{source} sent an answer that is not JSON"),
    }
}

/// A host name as a source wrote it, made comparable: lower case, no
/// trailing dot, no wildcard label. `None` when it is not a host name.
pub(crate) fn clean_host(raw: &str) -> Option<String> {
    let h = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let h = h.strip_prefix("*.").unwrap_or(&h);
    let ok = h.len() >= 4
        && h.len() <= 253
        && h.contains('.')
        && !h.starts_with('.')
        && !h.contains("..")
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    // An address is not a name.
    (ok && h.parse::<IpAddr>().is_err()).then(|| h.to_string())
}

/// A whole name a source reported, when it is `domain` or under it.
pub(crate) fn within(domain: &str, name: &str) -> Option<String> {
    let h = clean_host(name)?;
    (h == domain || h.ends_with(&format!(".{domain}"))).then_some(h)
}

/// The whole name for an entry of a list of labels (`www`, `a.b`, `*.dev`)
/// under `domain`. A source that returns whole names is read with
/// [`within`] instead.
pub(crate) fn under(domain: &str, label: &str) -> Option<String> {
    let l = label.trim().trim_matches('.').to_ascii_lowercase();
    let l = l.strip_prefix("*.").unwrap_or(&l);
    if l.is_empty() || l == "*" {
        return None;
    }
    if let Some(h) = within(domain, l) {
        return Some(h);
    }
    clean_host(&format!("{l}.{domain}"))
}

/// A name that labels a DNS record rather than a host: `_dmarc.example.com`,
/// `k2._domainkey.example.com`, `_sip._tcp.example.com`. DNS datasets list
/// them beside real hosts.
pub(crate) fn is_record_name(host: &str) -> bool {
    host.split('.').any(|label| label.starts_with('_'))
}

/// Emit the whole names a source lists under `domain`, each once per scan,
/// at most `cap` of them per scan. Names outside `domain` and names of DNS
/// records are dropped.
/// Returns how many were new.
pub(crate) async fn emit_subdomains<I, S>(
    ctx: &ModuleCtx,
    src: &Event,
    domain: &str,
    names: I,
    cap: usize,
) -> usize
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut new = 0;
    for name in names {
        let Some(host) = within(domain, name.as_ref()) else {
            continue;
        };
        if host == domain || is_record_name(&host) {
            continue;
        }
        if ctx.seen_count("host") >= cap {
            break;
        }
        if !ctx.first_in("host", host.clone()) {
            continue;
        }
        let ty = if ctx.is_on_target_host(&host) {
            "INTERNET_NAME"
        } else {
            "AFFILIATE_INTERNET_NAME"
        };
        ctx.emit(ty, host, src).await;
        new += 1;
    }
    new
}

/// The domain an event names, lower case and without a trailing dot.
pub(crate) fn domain_of(event: &Event) -> Option<String> {
    clean_host(&event.data)
}

/// Public, routable addresses only: a private or reserved address means
/// nothing to an internet-wide data source.
pub(crate) fn public_ip(s: &str) -> Option<IpAddr> {
    crate::net::public_ip(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_is_taken_out_of_messages() {
        let msg = "error sending request for url (https://api.test/host/1.2.3.4?key=s3cr3tk3y)";
        assert_eq!(
            redact(msg, "s3cr3tk3y"),
            "error sending request for url (https://api.test/host/1.2.3.4?key=***)"
        );
        // A key too short to be one is left alone rather than shredding the text.
        assert_eq!(redact("a b c", "a"), "a b c");
        assert_eq!(redact("plain", ""), "plain");
    }

    #[test]
    fn host_names_are_cleaned() {
        assert_eq!(
            clean_host(" WWW.Example.com. "),
            Some("www.example.com".into())
        );
        assert_eq!(
            clean_host("*.dev.example.com"),
            Some("dev.example.com".into())
        );
        assert_eq!(
            clean_host("_dmarc.example.com"),
            Some("_dmarc.example.com".into())
        );
        for bad in [
            "",
            "localhost",
            "a b.example.com",
            "1.2.3.4",
            "x..y.com",
            ".example.com",
            "exa mple",
            "http://x.com",
        ] {
            assert_eq!(clean_host(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn labels_and_full_names_both_land_under_the_domain() {
        assert_eq!(under("example.com", "www"), Some("www.example.com".into()));
        assert_eq!(under("example.com", "a.b"), Some("a.b.example.com".into()));
        assert_eq!(
            under("example.com", "www.example.com"),
            Some("www.example.com".into())
        );
        assert_eq!(
            under("example.com", "*.dev"),
            Some("dev.example.com".into())
        );
        assert_eq!(
            under("example.com", "example.com"),
            Some("example.com".into())
        );
        assert_eq!(under("example.com", ""), None);
        assert_eq!(under("example.com", "*"), None);
        assert_eq!(under("example.com", "bad name"), None);
    }

    #[test]
    fn whole_names_outside_the_domain_are_dropped() {
        assert_eq!(
            within("example.com", "Mail.Example.com."),
            Some("mail.example.com".into())
        );
        assert_eq!(
            within("example.com", "example.com"),
            Some("example.com".into())
        );
        // Ending in the same letters is not being under the domain.
        assert_eq!(within("example.com", "notexample.com"), None);
        assert_eq!(within("example.com", "example.com.evil.test"), None);
        assert_eq!(within("example.com", "www.other.test"), None);
    }

    #[test]
    fn record_names_are_told_from_hosts() {
        for name in [
            "_dmarc.example.com",
            "k2._domainkey.example.com",
            "_sip._tcp.example.com",
        ] {
            assert!(is_record_name(name), "{name}");
        }
        for name in ["www.example.com", "my_host.example.com", "a-b.example.com"] {
            assert!(!is_record_name(name), "{name}");
        }
    }

    #[test]
    fn only_public_addresses() {
        for ok in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(public_ip(ok).is_some(), "{ok}");
        }
        for no in [
            "10.0.0.1",
            "192.168.1.1",
            "172.16.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "192.0.2.1",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "ff02::1",
            "2001:db8::1",
            "not-an-ip",
            "",
        ] {
            assert!(public_ip(no).is_none(), "{no}");
        }
    }
}
