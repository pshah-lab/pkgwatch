//! Network capability + hardened HTTP client construction.

use std::time::Duration;

/// Proof that the user allowed network access for this run. Constructed only via
/// [`NetCapability::grant_for_online_run`], which the CLI calls only when `--offline` is absent
/// (CI greps for other call sites). Every networked type in this crate requires one.
#[derive(Debug)]
pub struct NetCapability {
    _private: (),
}

impl NetCapability {
    pub fn grant_for_online_run() -> Self {
        NetCapability { _private: () }
    }
}

#[derive(Clone, Debug)]
pub struct HttpConfig {
    pub user_agent: String,
    pub timeout: Duration,
    pub connect_timeout: Duration,
    /// Production: true. OSV.dev serves responses > 32 MiB only over HTTP/2.
    pub require_http2: bool,
}

impl Default for HttpConfig {
    fn default() -> Self {
        HttpConfig {
            // Generic client name: never include user/host identifying data.
            user_agent: concat!("pkgwatch/", env!("CARGO_PKG_VERSION")).to_owned(),
            timeout: Duration::from_secs(60),
            connect_timeout: Duration::from_secs(15),
            require_http2: true,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("HTTP client setup failed: {0}")]
    Setup(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("HTTP {status}")]
    Status { status: u16 },
    #[error(
        "server did not negotiate HTTP/2 (got {0}); refusing (responses could be truncated at 32 MiB)"
    )]
    NotHttp2(String),
    #[error("response exceeded {limit} bytes")]
    TooLarge { limit: usize },
    #[error("malformed response: {0}")]
    Malformed(String),
}

impl NetError {
    /// Worth retrying with backoff.
    pub fn is_transient(&self) -> bool {
        match self {
            NetError::Transport(_) => true,
            NetError::Status { status } => *status == 429 || *status >= 500,
            _ => false,
        }
    }
}

pub struct Http {
    pub(crate) client: reqwest::Client,
    pub(crate) cfg: HttpConfig,
}

impl Http {
    pub fn new(_cap: &NetCapability, cfg: HttpConfig) -> Result<Self, NetError> {
        // TLS: rustls with the aws-lc-rs provider (post-quantum hybrid key exchange) and the
        // OS trust store via rustls-platform-verifier (works behind corporate TLS proxies).
        let client = reqwest::Client::builder()
            .user_agent(cfg.user_agent.clone())
            .timeout(cfg.timeout)
            .connect_timeout(cfg.connect_timeout)
            .redirect(reqwest::redirect::Policy::limited(5))
            .build()
            .map_err(|e| NetError::Setup(e.to_string()))?;
        Ok(Http { client, cfg })
    }

    pub(crate) fn check_version(&self, resp: &reqwest::Response) -> Result<(), NetError> {
        if self.cfg.require_http2 && resp.version() != reqwest::Version::HTTP_2 {
            return Err(NetError::NotHttp2(format!("{:?}", resp.version())));
        }
        Ok(())
    }

    /// Read a body with a hard size cap.
    pub(crate) async fn read_capped(
        mut resp: reqwest::Response,
        limit: usize,
    ) -> Result<Vec<u8>, NetError> {
        let mut buf = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?
        {
            if buf.len() + chunk.len() > limit {
                return Err(NetError::TooLarge { limit });
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(buf)
    }

    pub async fn get_bytes(&self, url: &str, limit: usize) -> Result<Vec<u8>, NetError> {
        self.get_bytes_within(url, limit, None).await
    }

    /// Like [`Http::get_bytes`], with a per-request total timeout replacing the client's default
    /// (large bulk downloads).
    pub async fn get_bytes_within(
        &self,
        url: &str,
        limit: usize,
        timeout: Option<Duration>,
    ) -> Result<Vec<u8>, NetError> {
        let mut req = self.client.get(url);
        if let Some(t) = timeout {
            req = req.timeout(t);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| NetError::Transport(e.to_string()))?;
        self.check_version(&resp)?;
        let status = resp.status().as_u16();
        if status != 200 {
            return Err(NetError::Status { status });
        }
        if resp.content_length().is_some_and(|n| n > limit as u64) {
            return Err(NetError::TooLarge { limit });
        }
        Self::read_capped(resp, limit).await
    }

    /// GET several URLs with at most `concurrency` requests in flight; results are index-aligned.
    pub async fn get_many(
        &self,
        urls: &[String],
        limit: usize,
        concurrency: usize,
    ) -> Vec<Result<Vec<u8>, NetError>> {
        let mut out: Vec<Option<Result<Vec<u8>, NetError>>> =
            (0..urls.len()).map(|_| None).collect();
        let mut set = tokio::task::JoinSet::new();
        let mut next = 0;
        while next < urls.len() || !set.is_empty() {
            while next < urls.len() && set.len() < concurrency.max(1) {
                let http = Http {
                    client: self.client.clone(),
                    cfg: self.cfg.clone(),
                };
                let url = urls[next].clone();
                let i = next;
                set.spawn(async move { (i, http.get_bytes(&url, limit).await) });
                next += 1;
            }
            match set.join_next().await {
                Some(Ok((i, r))) => out[i] = Some(r),
                Some(Err(e)) => {
                    // A panicked/cancelled task: fail every unresolved slot rather than guess.
                    for slot in out.iter_mut().filter(|s| s.is_none()) {
                        *slot = Some(Err(NetError::Transport(format!("task failed: {e}"))));
                    }
                    set.abort_all();
                    break;
                }
                None => break,
            }
        }
        out.into_iter()
            .map(|o| o.unwrap_or_else(|| Err(NetError::Transport("request not completed".into()))))
            .collect()
    }
}

/// Exponential backoff with jitter: 500ms, 1s, 2s (+ up to 250ms).
pub(crate) async fn backoff(attempt: u32) {
    let base = 500u64 << attempt.min(5);
    let jitter = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0) as u64)
        % 250;
    tokio::time::sleep(Duration::from_millis(base + jitter)).await;
}
