//! Where `serve` listens, and the address it gives out.
//!
//! On a laptop both are `127.0.0.1:5001`. In a container or on a hosting
//! platform they differ: the server listens on every interface, on the port
//! the platform names in `PORT`, and people reach it at a public address
//! behind the platform's proxy.

use anyhow::{bail, Context, Result};
use std::net::{IpAddr, SocketAddr};

const DEFAULT_HOST: &str = "127.0.0.1";
const DEFAULT_PORT: u16 = 5001;

/// The `host:port` to listen on. `bind` is `--bind` or `SPIDERFOOTPLUS_BIND`:
/// an address with a port is used as it is. An address without one, or no
/// address at all, takes the port from `port_env` (the `PORT` variable that
/// hosting platforms set), else 5001.
pub fn resolve_bind(bind: Option<&str>, port_env: Option<&str>) -> Result<String> {
    let host = match bind.map(str::trim).filter(|b| !b.is_empty()) {
        Some(b) if has_port(b) => return Ok(b.to_string()),
        Some(b) => b.trim_start_matches('[').trim_end_matches(']'),
        None => DEFAULT_HOST,
    };
    let is_ip = host.parse::<IpAddr>().is_ok();
    if host.is_empty() || (!is_ip && host.contains(':')) {
        bail!(
            "`{}` is not an address to listen on; use host:port, for example 0.0.0.0:5001",
            bind.unwrap_or_default().trim()
        );
    }
    let port = match port_env.map(str::trim).filter(|p| !p.is_empty()) {
        Some(p) => p
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .with_context(|| format!("PORT is `{p}`, which is not a port number"))?,
        None => DEFAULT_PORT,
    };
    Ok(if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })
}

/// Whether an address names its port: `0.0.0.0:5001`, `[::1]:5001`,
/// `localhost:5001`, and not `0.0.0.0`, `::1` or `localhost`.
fn has_port(addr: &str) -> bool {
    if addr.parse::<SocketAddr>().is_ok() {
        return true;
    }
    if addr.parse::<IpAddr>().is_ok() {
        return false;
    }
    addr.rsplit_once(':').is_some_and(|(host, port)| {
        !host.is_empty() && !host.contains(':') && port.parse::<u16>().is_ok()
    })
}

/// The address to open on this machine for a server listening on `bind`.
pub fn local_url(bind: &str) -> String {
    let at = bind
        .replace("0.0.0.0", "127.0.0.1")
        .replace("[::]", "[::1]");
    format!("http://{at}")
}

/// The link that signs a browser in: the token rides in the fragment, which
/// the browser never sends to the server, and the UI takes it out of the
/// address bar. Percent-encoded, so a token the operator chose (a platform's
/// generated secret is base64) arrives whole.
pub fn sign_in_link(url: &str, token: &str) -> String {
    let mut link = format!("{url}/#token=");
    for b in token.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            link.push(b as char);
        } else {
            link.push_str(&format!("%{b:02X}"));
        }
    }
    link
}

/// The address people open the web UI at when it is not the one the server
/// listens on: `--public-url` or `SPIDERFOOTPLUS_PUBLIC_URL`, else the one
/// the hosting platform gives the service (Render, Railway, Fly.io). None on
/// a machine of your own, where the listening address is the one to open.
pub fn public_url(
    explicit: Option<&str>,
    env: impl Fn(&str) -> Option<String>,
) -> Result<Option<String>> {
    if let Some(url) = explicit.map(str::trim).filter(|u| !u.is_empty()) {
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            bail!("the public URL must start with https:// or http://, and `{url}` does not");
        }
        return Ok(Some(url.trim_end_matches('/').to_string()));
    }
    // Render gives the full address, Railway the host name, Fly.io the app's
    // name. The platform sets these, not a visitor; still, a name goes into
    // a link only when it is a plain host name.
    let host = |name: &str| {
        env(name).map(|v| v.trim().to_string()).filter(|v| {
            !v.is_empty()
                && v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        })
    };
    if let Some(url) = env("RENDER_EXTERNAL_URL").filter(|u| u.starts_with("https://")) {
        return Ok(Some(url.trim().trim_end_matches('/').to_string()));
    }
    if let Some(domain) = host("RAILWAY_PUBLIC_DOMAIN") {
        return Ok(Some(format!("https://{domain}")));
    }
    if let Some(app) = host("FLY_APP_NAME") {
        return Ok(Some(format!("https://{app}.fly.dev")));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bind(addr: Option<&str>, port: Option<&str>) -> String {
        resolve_bind(addr, port).unwrap()
    }

    #[test]
    fn on_a_laptop_it_listens_on_this_machine_only() {
        assert_eq!(bind(None, None), "127.0.0.1:5001");
        assert_eq!(bind(Some(""), None), "127.0.0.1:5001");
        // PORT moves the port, never the interface.
        assert_eq!(bind(None, Some("8080")), "127.0.0.1:8080");
    }

    #[test]
    fn an_address_with_a_port_is_used_as_it_is() {
        for addr in [
            "0.0.0.0:5001",
            "127.0.0.1:9000",
            "[::1]:5001",
            "localhost:7000",
        ] {
            assert_eq!(bind(Some(addr), Some("8080")), addr);
        }
    }

    #[test]
    fn an_address_without_a_port_takes_the_platforms_port() {
        assert_eq!(bind(Some("0.0.0.0"), Some("10000")), "0.0.0.0:10000");
        assert_eq!(bind(Some("0.0.0.0"), None), "0.0.0.0:5001");
        assert_eq!(bind(Some("localhost"), Some(" 8080 ")), "localhost:8080");
        assert_eq!(bind(Some("::"), Some("8080")), "[::]:8080");
        assert_eq!(bind(Some("[::1]"), None), "[::1]:5001");
    }

    #[test]
    fn a_bad_address_or_port_is_named() {
        let e = resolve_bind(Some("0.0.0.0"), Some("http")).unwrap_err();
        assert!(e.to_string().contains("PORT is `http`"), "{e}");
        assert!(resolve_bind(Some("0.0.0.0"), Some("0")).is_err());
        assert!(resolve_bind(Some("0.0.0.0"), Some("70000")).is_err());
        let e = resolve_bind(Some(":8080"), None).unwrap_err();
        assert!(e.to_string().contains("host:port"), "{e}");
        assert!(resolve_bind(Some("example.com:http"), None).is_err());
    }

    #[test]
    fn the_local_address_is_one_a_browser_can_open() {
        assert_eq!(local_url("0.0.0.0:5001"), "http://127.0.0.1:5001");
        assert_eq!(local_url("[::]:5001"), "http://[::1]:5001");
        assert_eq!(local_url("192.168.1.10:5001"), "http://192.168.1.10:5001");
    }

    #[test]
    fn the_sign_in_link_carries_any_token_whole() {
        assert_eq!(
            sign_in_link("http://127.0.0.1:5001", "0af3"),
            "http://127.0.0.1:5001/#token=0af3"
        );
        // What the UI reads back with decodeURIComponent.
        assert_eq!(
            sign_in_link("https://scans.example.com", "kY+7/Zq=&x é"),
            "https://scans.example.com/#token=kY%2B7%2FZq%3D%26x%20%C3%A9"
        );
    }

    fn platform(vars: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn the_public_address_comes_from_the_flag_then_the_platform() {
        let none = platform(&[]);
        assert_eq!(public_url(None, &none).unwrap(), None);
        assert_eq!(
            public_url(Some("https://scans.example.com/"), &none)
                .unwrap()
                .as_deref(),
            Some("https://scans.example.com")
        );
        assert!(public_url(Some("scans.example.com"), &none).is_err());

        let render = platform(&[("RENDER_EXTERNAL_URL", "https://sfp.onrender.com")]);
        assert_eq!(
            public_url(None, &render).unwrap().as_deref(),
            Some("https://sfp.onrender.com")
        );
        // What the operator says wins over what the platform says.
        assert_eq!(
            public_url(Some("https://scans.example.com"), &render)
                .unwrap()
                .as_deref(),
            Some("https://scans.example.com")
        );
        let railway = platform(&[("RAILWAY_PUBLIC_DOMAIN", "sfp-production.up.railway.app")]);
        assert_eq!(
            public_url(None, &railway).unwrap().as_deref(),
            Some("https://sfp-production.up.railway.app")
        );
        let fly = platform(&[("FLY_APP_NAME", "my-scans")]);
        assert_eq!(
            public_url(None, &fly).unwrap().as_deref(),
            Some("https://my-scans.fly.dev")
        );
    }

    #[test]
    fn a_platform_value_that_is_not_a_host_name_is_left_out() {
        for bad in ["", "  ", "a b", "x/y", "evil.example/#", "a\"b"] {
            let railway =
                move |name: &str| (name == "RAILWAY_PUBLIC_DOMAIN").then(|| bad.to_string());
            assert_eq!(public_url(None, railway).unwrap(), None, "{bad:?}");
        }
        let render = platform(&[("RENDER_EXTERNAL_URL", "")]);
        assert_eq!(public_url(None, &render).unwrap(), None);
    }
}
