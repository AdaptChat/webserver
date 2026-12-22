use crate::response::Response;

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::Request,
    response::{IntoResponse, Response as AxumResponse},
};
use axum_extra::headers::HeaderMap;
use dashmap::DashMap;
use essence::Error;
use tower::{Layer, Service};

use std::{
    future::Future,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, LazyLock, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::Instant;

#[derive(Clone, Debug, Hash)]
pub struct Bucket {
    pub tokens: u16,
    pub last_refill: Instant,
}

impl Bucket {
    #[must_use]
    pub const fn new(tokens: u16, last_refill: Instant) -> Self {
        Self {
            tokens,
            last_refill,
        }
    }
}

#[derive(Debug)]
pub struct Ratelimit<S> {
    inner: S,
    rate: u16,
    per: u16,
    buckets: Arc<DashMap<IpAddr, Bucket>>,
}

impl<S> Ratelimit<S> {
    #[inline]
    fn insert_headers(rate: u16, per: u16, headers: &mut HeaderMap) {
        headers.insert("X-RateLimit-Limit", rate.to_string().parse().unwrap());
        headers.insert("X-RateLimit-Per", per.to_string().parse().unwrap());
    }

    #[inline]
    const fn tokens_per_second(&self) -> f32 {
        self.rate as f32 / self.per as f32
    }

    #[allow(
        clippy::cast_lossless,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::result_large_err
    )]
    fn handle_ratelimit(&self, ip: IpAddr, now: Instant) -> Result<u16, AxumResponse> {
        let mut bucket = self
            .buckets
            .entry(ip)
            .or_insert_with(|| Bucket::new(self.rate, now));

        let elapsed = now.duration_since(bucket.last_refill);
        let secs_per_token = self.tokens_per_second().recip();
        let tokens_to_add = (elapsed.as_secs_f32() / secs_per_token).floor() as u16;
        if tokens_to_add > 0 {
            bucket.tokens = bucket.tokens.saturating_add(tokens_to_add).min(self.rate);
            bucket.last_refill += Duration::from_secs_f32(tokens_to_add as f32 * secs_per_token);
        }

        if bucket.tokens == 0 {
            let elapsed_since_refill = now.duration_since(bucket.last_refill).as_secs_f32();
            let time_until_next_token =
                Duration::from_secs_f32(secs_per_token - (elapsed_since_refill % secs_per_token));
            let retry_after = time_until_next_token;

            let mut response = Response::from(Error::Ratelimited {
                retry_after: retry_after.as_secs_f32(),
                ip: ip.to_string(),
                message: format!("You are being rate limited. Try again in {retry_after:?}.",),
            })
            .into_response();

            let headers = response.headers_mut();
            Self::insert_headers(self.rate, self.per, headers);
            headers.insert("X-RateLimit-Remaining", "0".parse().unwrap());
            headers.insert(
                "Retry-After",
                retry_after.as_secs_f32().to_string().parse().unwrap(),
            );

            return Err(response);
        }

        bucket.tokens -= 1;
        Ok(bucket.tokens)
    }
}

impl<S> Service<Request<Body>> for Ratelimit<S>
where
    S: Clone + Service<Request<Body>, Response = AxumResponse> + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future =
        Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send + 'static>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        let now = Instant::now();

        let Some(ip) = get_ip(&req) else {
            return Box::pin(async {
                Ok(Response::from(Error::MalformedIp {
                    message: String::from(
                        "Could not resolve an IP address from the request. \
                        We require a valid IP address to protect us from DoS attacks.",
                    ),
                })
                .into_response())
            });
        };

        match self.handle_ratelimit(ip, now) {
            Ok(count) => {
                let clone = self.inner.clone();
                let mut inner = std::mem::replace(&mut self.inner, clone);
                let (rate, per) = (self.rate, self.per);

                Box::pin(async move {
                    let mut result = inner.call(req).await?;
                    let headers = result.headers_mut();

                    Self::insert_headers(rate, per, headers);
                    headers.insert("X-RateLimit-Remaining", count.to_string().parse().unwrap());

                    Ok(result)
                })
            }
            Err(res) => Box::pin(async { Ok(res) }),
        }
    }
}

type Buckets = Arc<DashMap<IpAddr, Bucket>>;

/// The buckets of all rate limits, along with the time it takes to fully refill them.
static ALL_BUCKETS: Mutex<Vec<(Duration, Buckets)>> = Mutex::new(Vec::new());

/// Periodically removes buckets which are full again, as they are equivalent to new ones.
pub async fn evict_idle_buckets() {
    let mut interval = tokio::time::interval(Duration::from_secs(60));
    loop {
        interval.tick().await;
        for (per, buckets) in &*ALL_BUCKETS.lock().unwrap() {
            buckets.retain(|_, bucket| bucket.last_refill.elapsed() <= *per);
            buckets.shrink_to_fit();
        }
    }
}

#[derive(Clone, Debug)]
pub struct RatelimitLayer {
    pub rate: u16,
    pub per: u16,
    pub buckets: Buckets,
}

impl RatelimitLayer {
    #[must_use]
    pub fn new(rate: u16, per: u16) -> Self {
        let buckets = Arc::new(DashMap::new());
        ALL_BUCKETS
            .lock()
            .unwrap()
            .push((Duration::from_secs(per.into()), buckets.clone()));

        Self { rate, per, buckets }
    }
}

impl<S> Layer<S> for RatelimitLayer {
    type Service = Ratelimit<S>;

    fn layer(&self, inner: S) -> Self::Service {
        Ratelimit {
            inner,
            rate: self.rate,
            per: self.per,
            buckets: self.buckets.clone(),
        }
    }
}

/// Whether to trust the client IP header from peers which are not on the loopback interface. Only
/// enable this if this server is exclusively reachable through a proxy which sets the header.
static TRUST_PROXY_HEADERS: LazyLock<bool> = LazyLock::new(|| {
    std::env::var("TRUST_PROXY_HEADERS").is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
});

/// Resolves the IP address to rate limit the request by.
///
/// Clients can send any header they like, so the header set by Cloudflare is only used if the
/// request came from a trusted proxy. Other forwarding headers are never used, since Cloudflare
/// passes on the values which were sent by the client.
fn get_ip(req: &Request<Body>) -> Option<IpAddr> {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip().to_canonical())?;

    Some(resolve_ip(peer, req.headers(), *TRUST_PROXY_HEADERS))
}

fn resolve_ip(peer: IpAddr, headers: &HeaderMap, trust_any_peer: bool) -> IpAddr {
    let forwarded = (trust_any_peer || peer.is_loopback())
        .then(|| headers.get("cf-connecting-ip"))
        .flatten()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<IpAddr>().ok());

    normalize_ip(forwarded.unwrap_or(peer))
}

/// A single IPv6 client usually controls an entire /64 block, so the block is treated as one.
fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from(u128::from(ip) & !u128::from(u64::MAX))),
        ip @ IpAddr::V4(_) => ip,
    }
}

macro_rules! ratelimit {
    ($rate:expr, $per:expr) => {{
        tower::ServiceBuilder::new()
            .layer(axum::error_handling::HandleErrorLayer::new(|_| async {
                axum::response::Response::new(axum::body::Body::empty())
            }))
            .layer(tower::buffer::BufferLayer::new(1024))
            .layer(crate::ratelimit::RatelimitLayer::new($rate, $per))
    }};
}

pub(crate) use ratelimit;

#[cfg(test)]
mod tests {
    use super::*;

    fn resolve(peer: &str, header: &str, trust: bool) -> String {
        let mut headers = HeaderMap::new();
        headers.insert("cf-connecting-ip", header.parse().unwrap());
        headers.insert("x-forwarded-for", "9.9.9.9".parse().unwrap());
        resolve_ip(peer.parse().unwrap(), &headers, trust).to_string()
    }

    #[test]
    fn header_is_only_trusted_from_proxies() {
        assert_eq!(resolve("127.0.0.1", "1.2.3.4", false), "1.2.3.4");
        assert_eq!(resolve("5.6.7.8", "1.2.3.4", false), "5.6.7.8");
        assert_eq!(resolve("172.18.0.2", "1.2.3.4", true), "1.2.3.4");
        assert_eq!(resolve("127.0.0.1", "garbage", false), "127.0.0.1");
    }

    #[test]
    fn ipv6_is_limited_by_block() {
        assert_eq!(
            resolve("127.0.0.1", "2001:db8:1:2:3:4:5:6", false),
            resolve("127.0.0.1", "2001:db8:1:2:ffff::1", false),
        );
    }
}
