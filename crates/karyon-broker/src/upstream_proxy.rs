//! Host-only routing for the broker and the Hub's validated HTTPS destinations.
use crate::BrokerError;
use crate::egress_proxy::{DnsResolver, SystemDnsResolver};
use reqwest::{Client, Proxy, Url};
use std::net::IpAddr;
use zeroize::Zeroizing;

// Proxy URLs can contain credentials. Never include them in Debug or errors.
pub struct HostProxies {
    http: Option<Zeroizing<String>>,
    https: Option<Zeroizing<String>>,
    exclusions: String,
}

impl HostProxies {
    pub fn from_env() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        let first = |names: &[&str]| {
            names.iter().find_map(|key| {
                let value = lookup(key)?;
                let value = value.trim();
                (!value.is_empty()).then(|| value.to_owned())
            })
        };
        let explicit = first(&["KARYON_UPSTREAM_PROXY"]).map(Zeroizing::new);
        Self {
            http: explicit
                .clone()
                .or_else(|| first(&["HTTP_PROXY", "http_proxy"]).map(Zeroizing::new)),
            https: explicit.or_else(|| first(&["HTTPS_PROXY", "https_proxy"]).map(Zeroizing::new)),
            exclusions: first(&["NO_PROXY", "no_proxy"])
                .unwrap_or_default()
                .to_ascii_lowercase(),
        }
    }

    /// Match the operator-configured URL, never a guest's Host header.
    pub fn proxy_for(&self, url: &Url) -> Option<&str> {
        let proxy = match url.scheme() {
            "http" => self.http.as_ref()?,
            "https" => self.https.as_ref()?,
            _ => return None,
        };
        let host = url
            .host_str()?
            .trim_matches(['[', ']'])
            .trim_end_matches('.');
        let ip = host.parse::<IpAddr>().ok();
        if host == "localhost"
            || host.ends_with(".localhost")
            || ip.is_some_and(|ip| ip.to_canonical().is_loopback())
            || self
                .exclusions
                .split(',')
                .any(|rule| excluded(rule.trim(), host, ip, url.port_or_known_default()))
        {
            return None;
        }
        Some(proxy.as_str())
    }
}

fn excluded(rule: &str, host: &str, ip: Option<IpAddr>, port: Option<u16>) -> bool {
    if rule == "*" {
        return true;
    }
    if let Ok(network) = rule.parse::<ipnet::IpNet>() {
        return ip.is_some_and(|addr| network.contains(&addr));
    }
    let rule = match rule.rsplit_once(':') {
        Some((name, value)) if !name.contains(':') || name.ends_with(']') => {
            if value.parse::<u16>().ok() != port {
                return false;
            }
            name
        }
        _ => rule,
    };
    let rule = rule.trim_matches(['[', ']']).trim_end_matches('.');
    if let Some(addr) = ip {
        return rule
            .parse::<IpAddr>()
            .is_ok_and(|other| addr.to_canonical() == other.to_canonical());
    }
    let domain = rule.trim_start_matches("*.").trim_start_matches('.');
    !domain.is_empty()
        && (host == domain
            || host
                .strip_suffix(domain)
                .is_some_and(|prefix| prefix.ends_with('.')))
}

/// Separate pools keep proxy credentials off direct requests. The proxy hook
/// in reqwest is synchronous, so check DNS aliases asynchronously beforehand.
pub(crate) struct UpstreamClients {
    direct: Client,
    proxied: Client,
    proxies: HostProxies,
}

impl UpstreamClients {
    pub(crate) fn new(proxies: HostProxies) -> Result<Self, BrokerError> {
        let builder = || {
            Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
        };
        let invalid = |_| BrokerError::Upstream("invalid host upstream proxy".into());
        let direct = builder().build().map_err(invalid)?;
        let mut proxied = builder();
        if let Some(proxy) = &proxies.http {
            proxied = proxied.proxy(Proxy::http(proxy.as_str()).map_err(invalid)?);
        }
        if let Some(proxy) = &proxies.https {
            proxied = proxied.proxy(Proxy::https(proxy.as_str()).map_err(invalid)?);
        }
        let proxied = proxied.build().map_err(invalid)?;
        Ok(Self {
            direct,
            proxied,
            proxies,
        })
    }

    pub(crate) async fn for_url(&self, raw: &str) -> &Client {
        if let Ok(url) = Url::parse(raw)
            && self.use_proxy(&url, &SystemDnsResolver).await
        {
            return &self.proxied;
        }
        &self.direct
    }

    async fn use_proxy(&self, url: &Url, resolver: &dyn DnsResolver) -> bool {
        if self.proxies.proxy_for(url).is_none() {
            return false;
        }
        // Proxy-only networks may delegate public DNS to the proxy.
        if let (Some(name), Some(port)) = (url.domain(), url.port_or_known_default())
            && let Ok(addrs) = resolver.resolve(name, port).await
            && addrs.iter().any(|ip| ip.to_canonical().is_loopback())
        {
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(env: &[(&str, &str)]) -> HostProxies {
        HostProxies::from_lookup(|key| {
            env.iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| value.to_string())
        })
    }

    #[test]
    fn host_proxy_precedence_and_exclusions() {
        let standard = settings(&[
            ("HTTPS_PROXY", "http://secure:8080"),
            ("http_proxy", "http://plain:8080"),
            (
                "NO_PROXY",
                " .EXAMPLE.org, 192.0.2.0/24, service.test:8443, [2001:db8::1]",
            ),
        ]);
        let selected = |raw| standard.proxy_for(&Url::parse(raw).unwrap());
        assert_eq!(
            selected("https://api.openai.com"),
            Some("http://secure:8080")
        );
        assert_eq!(selected("http://api.openai.com"), Some("http://plain:8080"));
        assert_eq!(
            selected("https://notexample.org"),
            Some("http://secure:8080")
        );
        assert_eq!(selected("https://service.test"), Some("http://secure:8080"));
        for url in [
            "https://example.org",
            "https://api.example.org.",
            "http://192.0.2.8",
            "https://service.test:8443",
            "https://[2001:db8::1]",
        ] {
            assert_eq!(selected(url), None, "{url}");
        }

        let explicit = settings(&[
            ("KARYON_UPSTREAM_PROXY", "http://operator:7890"),
            ("HTTPS_PROXY", "http://secure:8080"),
            ("HTTP_PROXY", "http://plain:8080"),
            ("no_proxy", "private.test"),
        ]);
        for url in ["http://public.test", "https://public.test"] {
            assert_eq!(
                explicit.proxy_for(&Url::parse(url).unwrap()),
                Some("http://operator:7890")
            );
        }
        assert_eq!(
            explicit.proxy_for(&Url::parse("https://private.test").unwrap()),
            None
        );
        let all = settings(&[("https_proxy", "http://local:7890"), ("no_proxy", "*")]);
        assert_eq!(all.proxy_for(&Url::parse("https://8.8.8.8").unwrap()), None);
    }

    #[tokio::test]
    async fn loopback_always_bypasses_even_with_mixed_dns_answers() {
        struct Mixed;
        #[async_trait::async_trait]
        impl DnsResolver for Mixed {
            async fn resolve(&self, name: &str, _: u16) -> std::io::Result<Vec<IpAddr>> {
                assert_eq!(name, "mock.test");
                Ok(vec![
                    "8.8.8.8".parse().unwrap(),
                    "127.0.0.2".parse().unwrap(),
                ])
            }
        }
        let clients =
            UpstreamClients::new(settings(&[("KARYON_UPSTREAM_PROXY", "http://proxy:7890")]))
                .unwrap();
        for raw in [
            "http://LOCALHOST.",
            "https://sub.localhost",
            "http://127.24.0.1:42",
            "https://127.1",
            "https://[::1]",
            "http://[::ffff:127.0.0.2]",
            "https://mock.test",
        ] {
            assert!(
                !clients.use_proxy(&Url::parse(raw).unwrap(), &Mixed).await,
                "{raw}"
            );
        }
    }

    #[tokio::test]
    async fn http_uses_the_proxy_without_following_redirects_but_mock_is_direct() {
        use tokio::net::TcpListener;
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_url = format!("http://{}/mock", mock.local_addr().unwrap());
        let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
        let clients = UpstreamClients::new(settings(&[("HTTP_PROXY", &proxy_url)])).unwrap();
        let app = axum::Router::new().fallback(axum::response::Redirect::temporary("/unexpected"));
        let server = tokio::spawn(async move { axum::serve(proxy, app).await.unwrap() });
        let app = axum::Router::new().fallback(|| async { "local" });
        let local = tokio::spawn(async move { axum::serve(mock, app).await.unwrap() });
        let target = "http://192.0.2.1/v1/messages";
        let response = clients
            .for_url(target)
            .await
            .post(target)
            .timeout(std::time::Duration::from_secs(3))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::TEMPORARY_REDIRECT);
        let response = clients
            .for_url(&mock_url)
            .await
            .post(&mock_url)
            .send()
            .await
            .unwrap();
        assert_eq!(response.text().await.unwrap(), "local");
        server.abort();
        local.abort();
    }
}
