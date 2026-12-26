use super::*;

pub(super) struct ConnGuard {
    pub(super) counter: Arc<AtomicUsize>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> &str {
    if let Some(s) = payload.downcast_ref::<&str>() {
        s
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.as_str()
    } else {
        "non-string panic payload"
    }
}

fn write_panic_500(stream: &mut TcpStream) {
    const ERR_BODY: &str = "Internal Server Error";
    const _: () = assert!(ERR_BODY.len() == 21);
    const ERR_500: &[u8] = concat!(
        "HTTP/1.1 500 Internal Server Error\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "Content-Length: 21\r\n",
        "Cache-Control: no-store\r\n",
        "X-Content-Type-Options: nosniff\r\n",
        "Referrer-Policy: no-referrer\r\n",
        "Connection: close\r\n\r\n",
        "Internal Server Error"
    )
    .as_bytes();
    let _ = stream.set_nonblocking(true);
    let _ = stream.write(ERR_500);
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

fn write_busy_503(stream: &mut TcpStream) {
    const BUSY_BODY: &str = "Too many concurrent requests";
    const _: () = assert!(BUSY_BODY.len() == 28);
    const BUSY_503: &[u8] = concat!(
        "HTTP/1.1 503 Service Unavailable\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "Content-Length: 28\r\n",
        "Cache-Control: no-store\r\n",
        "X-Content-Type-Options: nosniff\r\n",
        "Referrer-Policy: no-referrer\r\n",
        "Connection: close\r\n\r\n",
        "Too many concurrent requests"
    )
    .as_bytes();
    let _ = stream.set_nonblocking(true);
    let _ = stream.write(BUSY_503);
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

fn is_slow_io_endpoint(path: &str) -> bool {
    matches!(
        path,
        "/api/web_proxy"
            | "/api/favicon"
            | "/api/shields/filter_lists/update"
            | "/api/omnibox/remote_suggest"
            | "/api/page/screenshot"
            | "/api/privacy/cookies"
    ) || path.starts_with("/api/mullvad/")
        || path.starts_with("/api/privacy/cookies/")
}

struct SlowIoJob {
    stream: TcpStream,
    req: ParsedHttpRequest,
    _conn_guard: Option<ConnGuard>,
}

const DEMAND_WORKER_IDLE_TIMEOUT: Duration = Duration::from_secs(45);
const HTTP_BASELINE_WORKERS: usize = 4;
const SLOW_IO_BASELINE_WORKERS: usize = 1;

struct SlowIoQueueState {
    jobs: VecDeque<SlowIoJob>,
    idle_workers: usize,
    live_workers: usize,
}

/// Bounded demand-spawn secondary worker pool for slow blocking outbound/CLI routes so `/`,
/// `/api/state`, `/api/extensions/list`, and popovers never starve behind remote HTTP or daemon calls.
pub(super) struct SlowIoThreadPool {
    queue: Arc<(Mutex<SlowIoQueueState>, Condvar)>,
    shell: Arc<Mutex<SingularityBrowserShell>>,
    cfg: ServerConfig,
    baseline_workers: usize,
    max_workers: usize,
}

impl SlowIoThreadPool {
    fn new(
        max_workers: usize,
        shell: Arc<Mutex<SingularityBrowserShell>>,
        cfg: ServerConfig,
    ) -> Self {
        let max_workers = max_workers.max(SLOW_IO_BASELINE_WORKERS);
        let baseline_workers = SLOW_IO_BASELINE_WORKERS.min(max_workers);
        let queue: Arc<(Mutex<SlowIoQueueState>, Condvar)> = Arc::new((
            Mutex::new(SlowIoQueueState {
                jobs: VecDeque::with_capacity(MAX_SLOW_IO_QUEUE),
                idle_workers: 0,
                live_workers: 0,
            }),
            Condvar::new(),
        ));
        let pool = Self {
            queue,
            shell,
            cfg,
            baseline_workers,
            max_workers,
        };
        for _ in 0..baseline_workers {
            let mut guard = pool.queue.0.lock().unwrap_or_else(|e| e.into_inner());
            guard.live_workers += 1;
            drop(guard);
            pool.spawn_worker();
        }
        pool
    }

    fn spawn_worker(&self) {
        let q = Arc::clone(&self.queue);
        let s = Arc::clone(&self.shell);
        let c = self.cfg.clone();
        let baseline = self.baseline_workers;
        let spawn_res = std::thread::Builder::new()
            .name("singularity-slow-io".into())
            .stack_size(2 * 1024 * 1024)
            .spawn(move || loop {
                let job = {
                    let (lock, cvar) = &*q;
                    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    guard.idle_workers += 1;
                    let mut should_exit = false;
                    while guard.jobs.is_empty() {
                        if guard.live_workers > baseline {
                            let (next_guard, timeout_res) = cvar
                                .wait_timeout(guard, DEMAND_WORKER_IDLE_TIMEOUT)
                                .unwrap_or_else(|e| e.into_inner());
                            guard = next_guard;
                            if timeout_res.timed_out()
                                && guard.jobs.is_empty()
                                && guard.live_workers > baseline
                            {
                                should_exit = true;
                                break;
                            }
                        } else {
                            guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
                        }
                    }
                    guard.idle_workers = guard.idle_workers.saturating_sub(1);
                    if should_exit {
                        guard.live_workers = guard.live_workers.saturating_sub(1);
                        return;
                    }
                    guard.jobs.pop_front()
                };
                if let Some(SlowIoJob {
                    stream,
                    req,
                    _conn_guard,
                }) = job
                {
                    let mut stream_slot = Some(stream);
                    let shell_clone = Arc::clone(&s);
                    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let resp = dispatch_http_request(&req, &c, &shell_clone);
                        if let Some(s) = stream_slot.as_mut() {
                            let _ = write_http_response(s, &resp, false);
                        }
                    }));
                    if let Err(payload) = res {
                        eprintln!(
                            "[singularity-slow-io] request handler panicked: {}",
                            panic_payload_message(&payload)
                        );
                        if let Some(mut s) = stream_slot.take() {
                            write_panic_500(&mut s);
                        }
                    }
                    drop(_conn_guard);
                }
            });
        if spawn_res.is_err() {
            let mut guard = self.queue.0.lock().unwrap_or_else(|e| e.into_inner());
            guard.live_workers = guard.live_workers.saturating_sub(1);
        }
    }

    fn try_submit(&self, mut stream: TcpStream, req: ParsedHttpRequest, conn_guard: Option<ConnGuard>) {
        let should_spawn = {
            let (lock, cvar) = &*self.queue;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if guard.jobs.len() >= MAX_SLOW_IO_QUEUE {
                drop(guard);
                write_busy_503(&mut stream);
                drop(conn_guard);
                return;
            }
            guard.jobs.push_back(SlowIoJob {
                stream,
                req,
                _conn_guard: conn_guard,
            });
            let spawn = guard.idle_workers == 0 && guard.live_workers < self.max_workers;
            if spawn {
                guard.live_workers += 1;
            }
            cvar.notify_one();
            spawn
        };
        if should_spawn {
            self.spawn_worker();
        }
    }
}

pub(super) struct HttpQueueState {
    pub(super) streams: VecDeque<TcpStream>,
    pub(super) idle_workers: usize,
    pub(super) live_workers: usize,
}

/// Demand-spawn Rust worker pool for loopback HTTP/IPC requests — keeps a small warm baseline
/// while scaling up to `HTTP_WORKER_THREADS` on bursts and retiring idle excess workers after 45s.
pub(super) struct HttpThreadPool {
    pub(super) queue: Arc<(Mutex<HttpQueueState>, Condvar)>,
    shell: Arc<Mutex<SingularityBrowserShell>>,
    cfg: ServerConfig,
    active_conns: Arc<AtomicUsize>,
    slow_pool: Arc<SlowIoThreadPool>,
    baseline_workers: usize,
    max_workers: usize,
}

impl HttpThreadPool {
    pub(super) fn new(
        max_workers: usize,
        shell: Arc<Mutex<SingularityBrowserShell>>,
        cfg: ServerConfig,
        active_conns: Arc<AtomicUsize>,
    ) -> Self {
        let max_workers = max_workers.max(HTTP_BASELINE_WORKERS);
        let baseline_workers = HTTP_BASELINE_WORKERS.min(max_workers);
        let slow_pool = Arc::new(SlowIoThreadPool::new(
            SLOW_IO_WORKER_THREADS,
            Arc::clone(&shell),
            cfg.clone(),
        ));
        let queue: Arc<(Mutex<HttpQueueState>, Condvar)> = Arc::new((
            Mutex::new(HttpQueueState {
                streams: VecDeque::with_capacity(MAX_CONCURRENT_CONNECTIONS),
                idle_workers: 0,
                live_workers: 0,
            }),
            Condvar::new(),
        ));
        let pool = Self {
            queue,
            shell,
            cfg,
            active_conns,
            slow_pool,
            baseline_workers,
            max_workers,
        };
        for _ in 0..baseline_workers {
            let mut guard = pool.queue.0.lock().unwrap_or_else(|e| e.into_inner());
            guard.live_workers += 1;
            drop(guard);
            pool.spawn_worker();
        }
        pool
    }

    fn spawn_worker(&self) {
        let q = Arc::clone(&self.queue);
        let s = Arc::clone(&self.shell);
        let c = self.cfg.clone();
        let conns = Arc::clone(&self.active_conns);
        let slow = Arc::clone(&self.slow_pool);
        let baseline = self.baseline_workers;
        let spawn_res = std::thread::Builder::new()
            .name("singularity-http".into())
            .stack_size(2 * 1024 * 1024)
            .spawn(move || loop {
                let stream = {
                    let (lock, cvar) = &*q;
                    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    guard.idle_workers += 1;
                    let mut should_exit = false;
                    while guard.streams.is_empty() {
                        if guard.live_workers > baseline {
                            let (next_guard, timeout_res) = cvar
                                .wait_timeout(guard, DEMAND_WORKER_IDLE_TIMEOUT)
                                .unwrap_or_else(|e| e.into_inner());
                            guard = next_guard;
                            if timeout_res.timed_out()
                                && guard.streams.is_empty()
                                && guard.live_workers > baseline
                            {
                                should_exit = true;
                                break;
                            }
                        } else {
                            guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
                        }
                    }
                    guard.idle_workers = guard.idle_workers.saturating_sub(1);
                    if should_exit {
                        guard.live_workers = guard.live_workers.saturating_sub(1);
                        return;
                    }
                    guard.streams.pop_front()
                };
                if let Some(stream) = stream {
                    let mut stream_slot = Some(stream);
                    let mut guard_slot = Some(ConnGuard {
                        counter: Arc::clone(&conns),
                    });
                    let shell_clone = Arc::clone(&s);
                    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let _ = handle_ipc_connection(
                            &mut stream_slot,
                            &mut guard_slot,
                            shell_clone,
                            &c,
                            &conns,
                            &slow,
                        );
                    }));
                    if let Err(payload) = res {
                        eprintln!(
                            "[singularity-http] request handler panicked: {}",
                            panic_payload_message(&payload)
                        );
                        if let Some(mut s) = stream_slot.take() {
                            write_panic_500(&mut s);
                        }
                    }
                    drop(guard_slot);
                }
            });
        if spawn_res.is_err() {
            let mut guard = self.queue.0.lock().unwrap_or_else(|e| e.into_inner());
            guard.live_workers = guard.live_workers.saturating_sub(1);
        }
    }

    pub(super) fn submit(&self, stream: TcpStream, active_conns: &Arc<AtomicUsize>) {
        let _ = stream.set_nodelay(true);
        let prev = active_conns.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_CONCURRENT_CONNECTIONS {
            active_conns.fetch_sub(1, Ordering::AcqRel);
            // Non-blocking best-effort 503 rejection so a stalled local peer can never block
            // the single `singularity-http-accept` thread under connection saturation.
            let mut s = stream;
            write_busy_503(&mut s);
            return;
        }
        let should_spawn = {
            let (lock, cvar) = &*self.queue;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.streams.push_back(stream);
            let spawn = guard.idle_workers == 0 && guard.live_workers < self.max_workers;
            if spawn {
                guard.live_workers += 1;
            }
            cvar.notify_one();
            spawn
        };
        if should_spawn {
            self.spawn_worker();
        }
    }
}

pub(crate) struct ParsedHttpRequest {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) query: String,
    pub(crate) headers: HashMap<String, String>,
    pub(crate) body: Zeroizing<Vec<u8>>,
}

pub(crate) enum HttpBody {
    Owned(Vec<u8>),
    Secret(Zeroizing<Vec<u8>>),
    Shared(Arc<[u8]>),
    Static(&'static [u8]),
}

impl HttpBody {
    #[inline]
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Owned(v) => v.as_slice(),
            Self::Secret(v) => v.as_slice(),
            Self::Shared(b) => b.as_ref(),
            Self::Static(b) => b,
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.as_slice().len()
    }
}

impl std::ops::Deref for HttpBody {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl AsRef<[u8]> for HttpBody {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

pub(crate) struct HttpResponse {
    pub(crate) status: &'static str,
    pub(crate) content_type: &'static str,
    pub(crate) extra_headers: Vec<(&'static str, String)>,
    pub(crate) body: HttpBody,
}

impl HttpResponse {
    pub(crate) fn new(status: &'static str, content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type,
            extra_headers: Vec::new(),
            body: HttpBody::Owned(body),
        }
    }

    pub(crate) fn secret(status: &'static str, content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type,
            extra_headers: Vec::new(),
            body: HttpBody::Secret(Zeroizing::new(body)),
        }
    }

    pub(crate) fn shared(
        status: &'static str,
        content_type: &'static str,
        body: Arc<[u8]>,
    ) -> Self {
        Self {
            status,
            content_type,
            extra_headers: Vec::new(),
            body: HttpBody::Shared(body),
        }
    }

    pub(crate) fn static_bytes(
        status: &'static str,
        content_type: &'static str,
        body: &'static [u8],
    ) -> Self {
        Self {
            status,
            content_type,
            extra_headers: Vec::new(),
            body: HttpBody::Static(body),
        }
    }

    pub(crate) fn json(status: &'static str, val: &serde_json::Value) -> Self {
        Self::from_json_result(status, serde_json::to_vec(val))
    }

    pub(crate) fn json_secret<T: Serialize>(status: &'static str, val: &T) -> Self {
        let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
        Self::secret(status, "application/json; charset=utf-8", body)
    }

    pub(crate) fn json_serialize<T: Serialize>(status: &'static str, val: &T) -> Self {
        Self::from_json_result(status, serde_json::to_vec(val))
    }

    pub(crate) fn from_json_result(
        status: &'static str,
        res: Result<Vec<u8>, serde_json::Error>,
    ) -> Self {
        Self::new(
            status,
            "application/json; charset=utf-8",
            res.unwrap_or_else(|_| b"{}".to_vec()),
        )
    }

    pub(crate) fn json_bytes(status: &'static str, bytes: &'static [u8]) -> Self {
        Self::static_bytes(status, "application/json; charset=utf-8", bytes)
    }

    #[inline]
    pub(crate) fn json_ok_true() -> Self {
        Self::json_bytes("200 OK", b"{\"ok\":true}")
    }

    #[inline]
    pub(crate) fn json_ok_flag(ok: bool) -> Self {
        if ok {
            Self::json_bytes("200 OK", b"{\"ok\":true}")
        } else {
            Self::json_bytes("200 OK", b"{\"ok\":false}")
        }
    }

    pub(crate) fn json_error(status: &'static str, msg: &str) -> Self {
        #[derive(Serialize)]
        struct JsonErrorBody<'a> {
            error: &'a str,
        }
        Self::from_json_result(status, serde_json::to_vec(&JsonErrorBody { error: msg }))
    }

    pub(crate) fn text(status: &'static str, text: &str) -> Self {
        Self::new(status, "text/plain; charset=utf-8", text.as_bytes().to_vec())
    }

    pub(crate) fn with_header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.extra_headers.push((name, value.into()));
        self
    }
}


pub(super) fn read_http_request(
    stream: &mut TcpStream,
    idle_timeout: Duration,
    cfg: &ServerConfig,
    residual: &mut Zeroizing<Vec<u8>>,
) -> Result<Option<ParsedHttpRequest>, HttpResponse> {
    const HTTP_BODY_READ_CHUNK_BYTES: usize = 32 * 1024;
    const TIMEOUT_UPDATE_INTERVAL: Duration = Duration::from_millis(250);

    fn update_deadline_timeout(
        stream: &TcpStream,
        deadline: Instant,
        last_update: &mut Option<Instant>,
        timeout_msg: &str,
    ) -> Result<(), HttpResponse> {
        let now = Instant::now();
        let rem = deadline
            .checked_duration_since(now)
            .filter(|d| !d.is_zero())
            .ok_or_else(|| HttpResponse::text("408 Request Timeout", timeout_msg))?;
        let should_update = last_update.is_none_or(|prev| {
            now.saturating_duration_since(prev) >= TIMEOUT_UPDATE_INTERVAL
                || rem <= TIMEOUT_UPDATE_INTERVAL
        });
        if should_update {
            let _ = stream.set_read_timeout(Some(rem));
            *last_update = Some(now);
        }
        Ok(())
    }

    let mut raw = Zeroizing::new(Vec::with_capacity(4096.max(residual.len())));
    let mut chunk = Zeroizing::new([0u8; 4096]);
    let mut header_end: Option<usize> = None;
    let mut request_deadline: Option<Instant> = None;
    let mut idle_timeout_set = false;
    let mut last_timeout_update: Option<Instant> = None;

    if !residual.is_empty() {
        raw.extend_from_slice(residual);
        residual.clear();
        request_deadline = Some(Instant::now() + MAX_HTTP_REQUEST_READ_DURATION);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos + 4);
        } else if raw.len() > MAX_HTTP_HEADER_BYTES {
            return Err(HttpResponse::text(
                "431 Request Header Fields Too Large",
                "HTTP headers exceed maximum size",
            ));
        }
    }

    while header_end.is_none() {
        if let Some(dl) = request_deadline {
            update_deadline_timeout(stream, dl, &mut last_timeout_update, "HTTP request timed out")?;
        } else if !idle_timeout_set {
            let _ = stream.set_read_timeout(Some(idle_timeout));
            idle_timeout_set = true;
        }
        let n = match stream.read(&mut chunk[..]) {
            Ok(0) => {
                if raw.is_empty() {
                    return Ok(None);
                }
                break;
            }
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                if raw.is_empty() {
                    return Ok(None);
                }
                return Err(HttpResponse::text(
                    "408 Request Timeout",
                    "HTTP request timed out",
                ));
            }
            Err(_) => {
                if raw.is_empty() {
                    return Ok(None);
                }
                return Err(HttpResponse::text("400 Bad Request", "Malformed HTTP request"));
            }
        };
        if request_deadline.is_none() {
            request_deadline = Some(Instant::now() + MAX_HTTP_REQUEST_READ_DURATION);
        }
        let scan_from = raw.len().saturating_sub(3);
        raw.extend_from_slice(&chunk[..n]);
        if let Some(rel) = raw[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(scan_from + rel + 4);
            break;
        }
        if raw.len() > MAX_HTTP_HEADER_BYTES {
            return Err(HttpResponse::text(
                "431 Request Header Fields Too Large",
                "HTTP headers exceed maximum size",
            ));
        }
    }

    let Some(hdr_end) = header_end else {
        return Err(HttpResponse::text("400 Bad Request", "Incomplete HTTP headers"));
    };
    if hdr_end > MAX_HTTP_HEADER_BYTES {
        return Err(HttpResponse::text(
            "431 Request Header Fields Too Large",
            "HTTP headers exceed maximum size",
        ));
    }

    let header_str = String::from_utf8_lossy(&raw[..hdr_end - 4]);
    let mut lines = header_str.split("\r\n");
    let first_line = lines.next().unwrap_or("");
    let mut parts = first_line.split(' ');
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let full_target = parts.next().unwrap_or("");
    let http_version = parts.next().unwrap_or("");
    if method.is_empty()
        || !method.bytes().all(|b| b.is_ascii_alphabetic())
        || !full_target.starts_with('/')
        || full_target.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || !matches!(http_version, "HTTP/1.1" | "HTTP/1.0")
        || parts.next().is_some()
    {
        return Err(HttpResponse::text("400 Bad Request", "Invalid HTTP request line"));
    }

    const MAX_HTTP_HEADERS: usize = 128;
    let mut headers = HashMap::with_capacity(12);
    let mut header_count = 0usize;
    for line in lines {
        header_count += 1;
        if header_count > MAX_HTTP_HEADERS {
            return Err(HttpResponse::text(
                "431 Request Header Fields Too Large",
                "Too many HTTP headers",
            ));
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(HttpResponse::text("400 Bad Request", "Malformed HTTP header"));
        };
        let is_http_tchar = |b: u8| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        };
        if k.is_empty() || !k.bytes().all(is_http_tchar) {
            return Err(HttpResponse::text("400 Bad Request", "Invalid HTTP header name"));
        }
        if v.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(HttpResponse::text(
                "400 Bad Request",
                "Invalid HTTP header value",
            ));
        }
        let key = k.to_ascii_lowercase();
        let val = v.trim().to_string();
        if matches!(
            key.as_str(),
            "content-length"
                | "host"
                | "origin"
                | "sec-fetch-site"
                | "x-singularity-token"
                | "x-singularity-transfer"
                | "x-singularity-window"
        ) && headers.contains_key(&key)
        {
            return Err(HttpResponse::text(
                "400 Bad Request",
                "Duplicate security-sensitive HTTP header",
            ));
        }
        if key == "cookie" {
            headers
                .entry(key)
                .and_modify(|existing: &mut String| {
                    existing.push_str("; ");
                    existing.push_str(&val);
                })
                .or_insert(val);
        } else if key == "connection" {
            headers
                .entry(key)
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(&val);
                })
                .or_insert(val);
        } else {
            headers.insert(key, val);
        }
    }

    // Reject Transfer-Encoding (e.g. chunked) to prevent request smuggling and unbounded streaming.
    if headers.contains_key("transfer-encoding") {
        return Err(HttpResponse::text(
            "501 Not Implemented",
            "Transfer-Encoding is not supported",
        ));
    }

    // Cap request body size strictly BEFORE full auth (64 KiB max unauthenticated; 512 KiB authenticated;
    // 8 MiB bookmark import unlocked only when `X-Singularity-Token` is verified, never on cookie alone).
    let has_valid_token =
        cfg.verify_token(headers.get("x-singularity-token").map(String::as_str));
    let has_valid_auth = has_valid_token
        || cfg.verify_transfer_token(headers.get("x-singularity-transfer").map(String::as_str))
        || cfg.verify_session_cookie(headers.get("cookie").map(String::as_str));
    let is_bookmark_import_target = full_target == "/api/bookmarks/import-file"
        || full_target.starts_with("/api/bookmarks/import-file?")
        || full_target == "/api/bookmarks/import_netscape"
        || full_target.starts_with("/api/bookmarks/import_netscape?");
    let max_body_bytes = if !has_valid_auth {
        MAX_UNAUTH_HTTP_BODY_BYTES
    } else if is_bookmark_import_target && has_valid_token {
        MAX_BOOKMARK_IMPORT_BODY_BYTES
    } else {
        MAX_HTTP_BODY_BYTES
    };
    let content_length: usize = match headers.get("content-length") {
        Some(v) => {
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HttpResponse::text("400 Bad Request", "Invalid Content-Length"));
            }
            match v.parse::<usize>() {
                Ok(len) if len <= max_body_bytes => len,
                Ok(_) => {
                    return Err(HttpResponse::text(
                        "413 Payload Too Large",
                        "Request body exceeds maximum allowed size",
                    ));
                }
                Err(_) => {
                    return Err(HttpResponse::text("400 Bad Request", "Invalid Content-Length"));
                }
            }
        }
        None => 0,
    };

    let mut body = Zeroizing::new(Vec::with_capacity(content_length.min(256 * 1024)));
    let extra = &raw[hdr_end..];
    let initial_take = extra.len().min(content_length);
    body.extend_from_slice(&extra[..initial_take]);
    if extra.len() > initial_take {
        residual.extend_from_slice(&extra[initial_take..]);
    }
    if body.len() < content_length {
        let body_deadline =
            request_deadline.unwrap_or_else(|| Instant::now() + MAX_HTTP_REQUEST_READ_DURATION);
        let initial_buf_len = (content_length - body.len()).min(HTTP_BODY_READ_CHUNK_BYTES);
        let mut body_chunk = Zeroizing::new(vec![0u8; initial_buf_len]);
        while body.len() < content_length {
            update_deadline_timeout(
                stream,
                body_deadline,
                &mut last_timeout_update,
                "HTTP request body timed out",
            )?;
            let remaining = content_length - body.len();
            let to_read = remaining.min(body_chunk.len());
            match stream.read(&mut body_chunk[..to_read]) {
                Ok(0) => {
                    return Err(HttpResponse::text(
                        "400 Bad Request",
                        "Truncated request body",
                    ));
                }
                Ok(n) => body.extend_from_slice(&body_chunk[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    return Err(HttpResponse::text(
                        "408 Request Timeout",
                        "HTTP request body timed out",
                    ));
                }
                Err(_) => {
                    return Err(HttpResponse::text(
                        "400 Bad Request",
                        "Truncated request body",
                    ));
                }
            }
        }
    }

    let (path, query) = match full_target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (full_target.to_string(), String::new()),
    };

    Ok(Some(ParsedHttpRequest {
        method,
        path,
        query,
        headers,
        body,
    }))
}

fn passes_inline_favicon_guards(req: &ParsedHttpRequest, cfg: &ServerConfig) -> bool {
    if req.method != "GET" {
        return false;
    }
    let Some(host_hdr) = req.headers.get("host") else {
        return false;
    };
    if !cfg.is_valid_host(host_hdr) {
        return false;
    }
    if let Some(origin) = req.headers.get("origin") {
        if !cfg.is_valid_origin(origin) {
            return false;
        }
    }
    if let Some(sfs) = req.headers.get("sec-fetch-site") {
        let s = sfs.trim();
        if !s.eq_ignore_ascii_case("same-origin") && !s.eq_ignore_ascii_case("none") {
            return false;
        }
    }
    cfg.verify_token_or_session_cookie(req)
}

pub(super) fn handle_ipc_connection(
    stream_slot: &mut Option<TcpStream>,
    guard_slot: &mut Option<ConnGuard>,
    shell_mutex: Arc<Mutex<SingularityBrowserShell>>,
    cfg: &ServerConfig,
    active_conns: &AtomicUsize,
    slow_pool: &Arc<SlowIoThreadPool>,
) -> std::io::Result<()> {
    if let Some(s) = stream_slot.as_mut() {
        let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    }
    let mut residual = Zeroizing::new(Vec::new());
    for req_idx in 0..MAX_KEEPALIVE_REQUESTS_PER_CONN {
        // Strictly greater than advertised `Keep-Alive: timeout=2, max=64` to avoid RST races.
        let timeout = if req_idx == 0 {
            Duration::from_secs(3)
        } else {
            Duration::from_millis(2500)
        };
        let read_res = match stream_slot.as_mut() {
            Some(stream) => read_http_request(stream, timeout, cfg, &mut residual),
            None => break,
        };
        match read_res {
            Ok(Some(req)) => {
                let client_wants_close = req
                    .headers
                    .get("connection")
                    .map(|c| {
                        c.split(',')
                            .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
                    })
                    .unwrap_or(false);
                let pool_has_headroom =
                    active_conns.load(Ordering::Acquire) < (HTTP_WORKER_THREADS / 2);
                let keep_alive = !client_wants_close
                    && pool_has_headroom
                    && (req_idx + 1 < MAX_KEEPALIVE_REQUESTS_PER_CONN);
                if req.path == "/api/favicon"
                    && !cfg.is_private_browsing_hint()
                    && passes_inline_favicon_guards(&req, cfg)
                {
                    if let Some(resp) = favicon::try_serve_favicon_from_ram(&req, cfg) {
                        if let Some(stream) = stream_slot.as_mut() {
                            write_http_response(stream, &resp, keep_alive)?;
                        }
                        if !keep_alive {
                            break;
                        }
                        continue;
                    }
                }
                if is_slow_io_endpoint(&req.path) {
                    if let Some(stream) = stream_slot.take() {
                        let guard = guard_slot.take();
                        slow_pool.try_submit(stream, req, guard);
                    }
                    break;
                }
                let resp = dispatch_http_request(&req, cfg, &shell_mutex);
                if let Some(stream) = stream_slot.as_mut() {
                    write_http_response(stream, &resp, keep_alive)?;
                }
                if !keep_alive {
                    break;
                }
            }
            Ok(None) => break,
            Err(err_resp) => {
                if let Some(stream) = stream_slot.as_mut() {
                    let _ = write_http_response(stream, &err_resp, false);
                }
                break;
            }
        }
    }
    Ok(())
}

pub(crate) fn parse_json_body(req: &ParsedHttpRequest) -> serde_json::Value {
    if req.body.is_empty() {
        return serde_json::Value::Object(serde_json::Map::new());
    }
    serde_json::from_slice(&req.body)
        .unwrap_or_else(|_| serde_json::Value::Object(serde_json::Map::new()))
}

/// Enforces `POST` on mutating / secret-handling endpoints and parses the JSON body.
pub(crate) fn require_post_json(req: &ParsedHttpRequest) -> Result<serde_json::Value, HttpResponse> {
    if req.method != "POST" {
        return Err(HttpResponse::json_bytes(
            "405 Method Not Allowed",
            b"{\"error\":\"POST method required.\"}",
        ));
    }
    Ok(parse_json_body(req))
}

pub(super) fn generate_unique_cred_id() -> String {
    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    format!("cred-{}-{}", unix_now(), hex::encode(rnd))
}


pub(super) fn write_http_response(
    stream: &mut TcpStream,
    resp: &HttpResponse,
    keep_alive: bool,
) -> std::io::Result<()> {
    let (mut has_cache_ctrl, mut has_nosniff) = (false, false);
    for (k, _) in &resp.extra_headers {
        if k.eq_ignore_ascii_case("cache-control") {
            has_cache_ctrl = true;
        } else if k.eq_ignore_ascii_case("x-content-type-options") {
            has_nosniff = true;
        }
    }
    let conn_hdr = if keep_alive {
        "Connection: keep-alive\r\nKeep-Alive: timeout=2, max=64\r\n"
    } else {
        "Connection: close\r\n"
    };
    let mut header = Zeroizing::new(String::with_capacity(256 + resp.extra_headers.len() * 48));
    use std::fmt::Write as _;
    let _ = write!(
        &mut *header,
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n",
        resp.status,
        resp.content_type,
        resp.body.len()
    );
    if !has_cache_ctrl {
        header.push_str("Cache-Control: no-store\r\n");
    }
    if !has_nosniff {
        header.push_str("X-Content-Type-Options: nosniff\r\n");
    }
    header.push_str("Referrer-Policy: no-referrer\r\n");
    header.push_str(conn_hdr);
    for (k, v) in &resp.extra_headers {
        if k.is_empty() || k.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b':') {
            continue;
        }
        header.push_str(k);
        header.push_str(": ");
        if v.bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            for ch in v.chars() {
                if !((ch as u32) < 0x20 && ch != '\t' || ch == '\x7f') {
                    header.push(ch);
                }
            }
        } else {
            header.push_str(v);
        }
        header.push_str("\r\n");
    }
    header.push_str("\r\n");

    // Vectored scatter/gather write sends header + body in a single OS call (`WSASend`/`writev`)
    // with ZERO copy of the response body (eliminates up to 100 MiB of transient heap duplication
    // on `/api/local_media` while preserving immediate zeroization of headers and owned secret bodies).
    let write_res = write_all_pair(stream, header.as_bytes(), resp.body.as_slice());
    header.zeroize();
    write_res
}

fn write_all_pair(stream: &mut TcpStream, mut a: &[u8], mut b: &[u8]) -> std::io::Result<()> {
    use std::io::IoSlice;
    while !a.is_empty() || !b.is_empty() {
        let written = if a.is_empty() {
            stream.write(b)
        } else if b.is_empty() {
            stream.write(a)
        } else {
            let bufs = [IoSlice::new(a), IoSlice::new(b)];
            stream.write_vectored(&bufs)
        };
        match written {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write whole HTTP response",
                ));
            }
            Ok(n) => {
                if n <= a.len() {
                    a = &a[n..];
                } else {
                    let b_adv = n - a.len();
                    a = &[];
                    b = &b[b_adv..];
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub(super) fn parse_query_params(q: &str) -> HashMap<String, String> {
    if q.is_empty() {
        return HashMap::new();
    }
    let mut map = HashMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(url_decode(k), url_decode(v));
    }
    map
}

#[inline]
fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Safe RFC 3986 / form URL decoder that preserves malformed `%` sequences instead of
/// dropping trailing bytes or fabricating NUL (`\0`) bytes.
pub fn url_decode(input: &str) -> String {
    let raw = input.as_bytes();
    if !raw.iter().any(|&b| b == b'+' || b == b'%' || b == 0) {
        return input.to_string();
    }
    let mut bytes = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            b'+' => {
                bytes.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < raw.len() => {
                if let (Some(hi), Some(lo)) =
                    (decode_hex_nibble(raw[i + 1]), decode_hex_nibble(raw[i + 2]))
                {
                    let val = (hi << 4) | lo;
                    if val != 0 {
                        bytes.push(val);
                    }
                    i += 3;
                    continue;
                }
                bytes.push(b'%');
                i += 1;
            }
            b => {
                if b != 0 {
                    bytes.push(b);
                }
                i += 1;
            }
        }
    }
    match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    }
}

/// Returns `true` if `url` (after trimming surrounding whitespace) begins with an ASCII
/// case-insensitive `http://` or `https://` scheme followed by at least one byte.
/// Uses byte-slice inspection (`as_bytes().get(..)`) so multi-byte UTF-8 inputs whose
/// character boundaries straddle byte offsets 7 or 8 never panic.
pub fn is_nonempty_http_url_prefix(url: &str) -> bool {
    let trimmed = url.trim();
    let bytes = trimmed.as_bytes();
    (bytes.len() > 7
        && bytes
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"http://")))
        || (bytes.len() > 8
            && bytes
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"https://")))
}

/// Strictly parses an HTTP(S) URL authority into `(host, port)`.
/// Rejects non-HTTP(S) schemes, embedded credentials (`user@host`), backslashes, whitespace,
/// control characters, empty hosts, and invalid ports, while properly supporting IPv6 literals `[::1]`.
pub fn parse_http_url_authority(url: &str) -> Result<(String, u16), &'static str> {
    if url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("URL contains invalid control characters or whitespace.");
    }
    let trimmed = url.trim();
    let (default_port, after_scheme) = if trimmed
        .as_bytes()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"https://"))
    {
        (443u16, &trimmed[8..])
    } else if trimmed
        .as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"http://"))
    {
        (80u16, &trimmed[7..])
    } else {
        return Err("Only HTTP and HTTPS protocols are allowed.");
    };

    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("URL contains invalid control characters or whitespace.");
    }

    let authority_end = after_scheme
        .find(&['/', '?', '#'][..])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.is_empty() {
        return Err("Missing hostname in URL.");
    }
    if authority.contains('@') || authority.contains('\\') {
        return Err("Embedded credentials (@) and backslashes in the host are rejected.");
    }

    if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or("Malformed IPv6 address in URL.")?;
        let ipv6_inner = &authority[1..close];
        if ipv6_inner.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("Invalid IPv6 address literal in URL.");
        }
        let host = authority[..=close].to_ascii_lowercase();
        let rest = &authority[close + 1..];
        let port = if rest.is_empty() {
            default_port
        } else if let Some(port_str) = rest.strip_prefix(':') {
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err("Invalid network port.");
            }
            let p: u16 = port_str.parse().map_err(|_| "Invalid network port.")?;
            if p == 0 {
                return Err("Invalid network port.");
            }
            p
        } else {
            return Err("Invalid IPv6 authority.");
        };
        return Ok((host, port));
    }

    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p_str)) => {
            if h.contains(':') {
                return Err("Unbracketed IPv6 address.");
            }
            if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err("Invalid network port.");
            }
            let p: u16 = p_str.parse().map_err(|_| "Invalid network port.")?;
            if p == 0 {
                return Err("Invalid network port.");
            }
            (h, p)
        }
        None => (authority, default_port),
    };

    if host.ends_with("..") {
        return Err("Hostname contains disallowed trailing dots.");
    }
    let normalized_host = host.trim_end_matches('.');
    if normalized_host.is_empty()
        || normalized_host.len() > 253
        || normalized_host.starts_with('.')
        || !normalized_host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        || !normalized_host.split('.').all(|lbl| {
            !lbl.is_empty()
                && lbl.len() <= 63
                && !lbl.starts_with('-')
                && !lbl.ends_with('-')
        })
    {
        return Err("Hostname contains disallowed characters.");
    }

    Ok((normalized_host.to_ascii_lowercase(), port))
}

pub(super) fn extract_origin_base(url: &str) -> String {
    if let Some(scheme_idx) = url.find("://") {
        let after_scheme = &url[scheme_idx + 3..];
        let auth_end = after_scheme
            .find(&['/', '?', '#'][..])
            .unwrap_or(after_scheme.len());
        return format!("{}/", &url[..scheme_idx + 3 + auth_end]);
    }
    url.to_string()
}

/// Classifies a navigation URL and CEF certificate error bitmask into one of the four UI
/// security indicator states: `"secure"`, `"insecure"`, `"cert_error"`, or `"internal"`.
pub fn classify_url_security(url: &str, cert_status_bits: u32) -> &'static str {
    if cert_status_bits != 0 {
        return "cert_error";
    }
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return "internal";
    }
    let starts_icase = |prefix: &str| {
        trimmed.len() >= prefix.len()
            && trimmed.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
    };
    const INTERNAL_SCHEMES: &[&str] = &[
        "singularity://",
        "browser://",
        "about:",
        "chrome-extension://",
        "chrome://",
        "data:",
        "blob:",
        "file://",
    ];
    if INTERNAL_SCHEMES.iter().any(|p| starts_icase(p)) {
        return "internal";
    }
    if starts_icase("https://") {
        return "secure";
    }
    if starts_icase("http://") {
        if let Ok((host, _port)) = parse_http_url_authority(trimmed) {
            let bare_host = host.trim_start_matches('[').trim_end_matches(']');
            let is_loopback = bare_host == "localhost"
                || bare_host.ends_with(".localhost")
                || bare_host
                    .parse::<IpAddr>()
                    .map(|ip| ip.is_loopback())
                    .unwrap_or(false);
            if is_loopback {
                return "secure";
            }
        }
        return "insecure";
    }
    "internal"
}

#[cfg(test)]
mod feat04_security_tests {
    use super::*;

    #[test]
    fn test_classify_url_security_states() {
        assert_eq!(classify_url_security("https://example.com/path", 0), "secure");
        assert_eq!(classify_url_security("HTTPS://EXAMPLE.COM", 0), "secure");
        assert_eq!(classify_url_security("http://example.com", 0), "insecure");
        assert_eq!(classify_url_security("http://93.184.216.34/login", 0), "insecure");
        assert_eq!(classify_url_security("http://127.0.0.1:8080/api", 0), "secure");
        assert_eq!(classify_url_security("http://localhost:3000", 0), "secure");
        assert_eq!(classify_url_security("http://[::1]:5173/", 0), "secure");
        assert_eq!(classify_url_security("browser://settings", 0), "internal");
        assert_eq!(classify_url_security("singularity://settings/mullvad", 0), "internal");
        assert_eq!(classify_url_security("about:blank", 0), "internal");
        assert_eq!(classify_url_security("", 0), "internal");
        assert_eq!(classify_url_security("   ", 0), "internal");
        assert_eq!(classify_url_security("https://expired.badssl.com", 1 << 1), "cert_error");
        assert_eq!(classify_url_security("https://self-signed.badssl.com", 0x04), "cert_error");
    }
}

/// Converts a human-readable page zoom percentage (`25..=500`, default `100`) into CEF's
/// logarithmic zoom level (`level = ln(pct / 100) / ln(1.2)`).
pub fn pct_to_cef_zoom(pct: u16) -> f64 {
    let clamped = pct.clamp(25, 500);
    if clamped == 100 {
        return 0.0;
    }
    (f64::from(clamped) / 100.0).ln() / 1.2_f64.ln()
}

/// Converts a CEF logarithmic zoom level (`1.2^level`) back into a rounded zoom percentage
/// clamped to `25..=500` (non-finite inputs default to `100`).
pub fn cef_zoom_to_pct(level: f64) -> u16 {
    if !level.is_finite() {
        return 100;
    }
    let clamped_level = level.clamp(-8.0, 9.0);
    (1.2_f64.powf(clamped_level) * 100.0)
        .round()
        .clamp(25.0, 500.0) as u16
}

#[cfg(test)]
mod opt09_http_tests {
    use super::*;

    #[test]
    fn test_opt09_http_post_1mib_pipelined_with_next_request() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let cfg = ServerConfig::new(addr.port());
        let token = cfg.ipc_token.as_ref().clone();

        const BODY_LEN: usize = 1024 * 1024;
        let payload: Vec<u8> = (0..BODY_LEN).map(|i| b'A' + (i % 26) as u8).collect();
        let expected_payload = payload.clone();

        let client_handle = std::thread::spawn(move || {
            let mut client = TcpStream::connect(addr).expect("connect");
            let hdr = format!(
                "POST /api/bookmarks/import-file HTTP/1.1\r\n\
                 Host: 127.0.0.1:{}\r\n\
                 X-Singularity-Token: {}\r\n\
                 Content-Length: {}\r\n\r\n",
                addr.port(),
                token,
                BODY_LEN
            );
            client.write_all(hdr.as_bytes()).expect("write hdr1");
            client.write_all(&payload).expect("write body1");
            // Immediately pipeline a second request on the same TCP stream
            let req2 = format!(
                "GET /api/state?rev=1 HTTP/1.1\r\n\
                 Host: 127.0.0.1:{}\r\n\
                 X-Singularity-Token: {}\r\n\r\n",
                addr.port(),
                token
            );
            client.write_all(req2.as_bytes()).expect("write req2");
            let _ = client.shutdown(std::net::Shutdown::Write);
        });

        let (mut server_stream, _) = listener.accept().expect("accept");
        let mut residual = Zeroizing::new(Vec::new());

        let first = read_http_request(&mut server_stream, Duration::from_secs(3), &cfg, &mut residual)
            .unwrap_or_else(|e| panic!("read req1 failed: {}", e.status))
            .expect("req1 present");
        assert_eq!(first.method, "POST");
        assert_eq!(first.path, "/api/bookmarks/import-file");
        assert_eq!(first.body.len(), BODY_LEN);
        assert_eq!(first.body.as_slice(), expected_payload.as_slice());

        let second = read_http_request(&mut server_stream, Duration::from_secs(3), &cfg, &mut residual)
            .unwrap_or_else(|e| panic!("read req2 failed: {}", e.status))
            .expect("req2 present");
        assert_eq!(second.method, "GET");
        assert_eq!(second.path, "/api/state");
        assert_eq!(second.query, "rev=1");
        assert!(second.body.is_empty());

        client_handle.join().expect("client join");
    }

    #[test]
    fn test_feat11_pct_to_cef_zoom_roundtrip_and_bounds() {
        assert_eq!(pct_to_cef_zoom(100), 0.0);
        assert_eq!(cef_zoom_to_pct(0.0), 100);
        assert!((pct_to_cef_zoom(120) - 1.0).abs() < 1e-12);
        assert_eq!(cef_zoom_to_pct(1.0), 120);

        for pct in [25u16, 33, 50, 67, 75, 80, 90, 100, 110, 125, 150, 175, 200, 250, 300, 400, 500] {
            let level = pct_to_cef_zoom(pct);
            assert!(level.is_finite(), "zoom level for {pct}% must be finite");
            assert_eq!(
                cef_zoom_to_pct(level),
                pct,
                "roundtrip mismatch for {pct}% (level={level})"
            );
        }

        // Clamping & non-finite safety
        assert_eq!(cef_zoom_to_pct(pct_to_cef_zoom(0)), 25);
        assert_eq!(cef_zoom_to_pct(pct_to_cef_zoom(999)), 500);
        assert_eq!(cef_zoom_to_pct(f64::NAN), 100);
        assert_eq!(cef_zoom_to_pct(f64::INFINITY), 100);
        assert_eq!(cef_zoom_to_pct(f64::NEG_INFINITY), 100);
    }

    #[test]
    fn test_feat11_customization_site_zoom_persistence_and_reset() {
        let dir = std::env::temp_dir().join(format!(
            "singularity_feat11_site_zoom_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("customization.json");

        let mut store = crate::CustomizationStore::default();
        assert_eq!(store.site_zoom("example.com"), None);

        // Set per-site zoom with mixed case & port normalization
        store.set_site_zoom("Example.COM:443", 125);
        assert_eq!(store.site_zoom("example.com"), Some(125));
        assert_eq!(store.site_zoom("EXAMPLE.COM"), Some(125));

        // Clamp extremes
        store.set_site_zoom("tiny.example", 5);
        assert_eq!(store.site_zoom("tiny.example"), Some(25));
        store.set_site_zoom("huge.example", 900);
        assert_eq!(store.site_zoom("huge.example"), Some(500));

        // Save and reload from disk
        store.save_to_path(&path).expect("save customization");
        let mut reloaded =
            crate::CustomizationStore::load_from_path(&path).expect("load customization");
        assert_eq!(reloaded.site_zoom("example.com"), Some(125));
        assert_eq!(reloaded.site_zoom("tiny.example"), Some(25));
        assert_eq!(reloaded.site_zoom("huge.example"), Some(500));

        // Reset to 100% removes the override cleanly
        reloaded.set_site_zoom("example.com", 100);
        assert_eq!(reloaded.site_zoom("example.com"), None);
        reloaded.save_to_path(&path).expect("resave customization");
        let reloaded2 =
            crate::CustomizationStore::load_from_path(&path).expect("reload customization");
        assert_eq!(reloaded2.site_zoom("example.com"), None);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Validates a save-file output path (for `Ctrl+S` Save Page HTML or Export PDF) cross-platform:
/// rejects empty/oversized paths, control characters, wildcards, UNC shares (`\\`, `//`),
/// Windows device namespaces (`\\?\`, `\\.\`), parent directory traversal (`..`), Alternate Data
/// Streams (`:`), Windows reserved DOS device names (`CON`, `NUL`, `PRN`, `AUX`, `COM1..9`,
/// `LPT1..9`), disallowed extensions, relative paths, missing/symlink parent directories, and
/// symlink/directory targets.
pub fn validate_safe_save_output_path(
    path: &str,
    allowed_exts: &[&str],
) -> Result<PathBuf, String> {
    if allowed_exts.is_empty() {
        return Err("No allowed output extensions specified.".to_string());
    }
    let trimmed = path.trim();
    if trimmed.is_empty()
        || trimmed.len() > 1024
        || trimmed
            .bytes()
            .any(|b| b <= 0x1f || b == 0x7f || matches!(b, b'"' | b'*' | b'?' | b'<' | b'>' | b'|'))
    {
        return Err("Invalid or disallowed save output path.".to_string());
    }
    if trimmed.starts_with("\\\\") || trimmed.starts_with("//") {
        return Err("UNC and device namespace paths are not permitted.".to_string());
    }
    if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
        return Err("Path traversal is not permitted.".to_string());
    }

    let last_seg = trimmed.rsplit(['/', '\\']).next().unwrap_or("");
    if last_seg.is_empty() || last_seg == "." || last_seg == ".." {
        return Err("Missing output filename.".to_string());
    }
    if last_seg.contains(':') {
        return Err("Alternate data streams are not permitted.".to_string());
    }
    if is_windows_reserved_device_name(last_seg) {
        return Err("Reserved Windows device names are not permitted.".to_string());
    }

    let ext = last_seg
        .rsplit_once('.')
        .filter(|(stem, ext)| !stem.is_empty() && !ext.is_empty())
        .map(|(_, ext)| ext)
        .ok_or_else(|| "Output path must include an allowed file extension.".to_string())?;
    let ext_allowed = allowed_exts.iter().any(|allowed| {
        let norm = allowed.trim().trim_start_matches('.');
        !norm.is_empty() && ext.eq_ignore_ascii_case(norm)
    });
    if !ext_allowed {
        return Err(format!("Output file extension '.{}' is not allowed.", ext));
    }

    validate_safe_local_path(
        trimmed,
        LocalPathPolicy {
            trim_whitespace: true,
            strip_quotes: false,
            reject_win_wildcards: true,
            check_file_uri_host: false,
            target: LocalPathTarget::OutputFile,
        },
    )
    .map_err(|e| e.to_string())
}

/// Sanitizes a page title into a safe cross-platform suggested filename with the given extension
/// (e.g. `"html"` or `"pdf"`), stripping control/forbidden characters, deduplicating a matching
/// trailing extension, bounding length, and guarding Windows reserved DOS device names.
pub fn sanitize_suggested_filename(title: &str, ext: &str) -> String {
    let mut ext_buf = [0u8; 16];
    let mut ext_len = 0usize;
    for b in ext.trim().trim_start_matches('.').bytes() {
        if b.is_ascii_alphanumeric() {
            ext_buf[ext_len] = b.to_ascii_lowercase();
            ext_len += 1;
            if ext_len == ext_buf.len() {
                break;
            }
        }
    }
    let final_ext = if ext_len == 0 {
        "html"
    } else {
        std::str::from_utf8(&ext_buf[..ext_len]).unwrap_or("html")
    };

    let mut collapsed = String::with_capacity(title.len().min(140));
    let mut prev_space = true;
    for c in title.chars() {
        if c.is_control()
            || matches!(
                c,
                '<' | '>'
                    | '"'
                    | '?'
                    | '*'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{200E}'
                    | '\u{200F}'
                    | '\u{061C}'
                    | '\u{FEFF}'
            )
        {
            continue;
        }
        let mapped = if matches!(c, '/' | '\\' | ':' | '|') || c.is_whitespace() {
            ' '
        } else {
            c
        };
        if mapped == ' ' {
            if !prev_space {
                collapsed.push(' ');
                prev_space = true;
            }
        } else {
            collapsed.push(mapped);
            prev_space = false;
        }
    }

    let mut stem = collapsed.trim_matches(|c: char| c.is_whitespace() || c == '.');

    // Strip redundant trailing extension (e.g. "report.pdf" + "pdf" -> "report", "index.htm" + "html" -> "index")
    let ext_suffix_len = final_ext.len() + 1;
    if stem.len() > ext_suffix_len
        && stem.as_bytes()[stem.len() - ext_suffix_len] == b'.'
        && stem.as_bytes()[stem.len() - final_ext.len()..].eq_ignore_ascii_case(final_ext.as_bytes())
    {
        stem = &stem[..stem.len() - ext_suffix_len];
    } else if final_ext == "html"
        && stem.len() > 4
        && stem.as_bytes()[stem.len() - 4..].eq_ignore_ascii_case(b".htm")
    {
        stem = &stem[..stem.len() - 4];
    }

    // Enforce both the 120-character readability cap and the 255-byte filesystem component limit
    // (reserving 2 bytes for the '.' separator and potential '_' prefix on Windows device names).
    let max_stem_bytes = 255usize.saturating_sub(final_ext.len() + 2);
    let mut trunc_end = 0usize;
    for (char_count, (idx, ch)) in stem.char_indices().enumerate() {
        let next_end = idx + ch.len_utf8();
        if char_count >= 120 || next_end > max_stem_bytes {
            break;
        }
        trunc_end = next_end;
    }
    let trimmed = stem[..trunc_end].trim_matches(|c: char| c.is_whitespace() || c == '.');

    let mut out = String::with_capacity(trimmed.len().max(4) + 2 + final_ext.len());
    if trimmed.is_empty() {
        out.push_str("page");
    } else {
        if is_windows_reserved_device_name(trimmed) {
            out.push('_');
        }
        out.push_str(trimmed);
    }
    out.push('.');
    out.push_str(final_ext);
    out
}

#[cfg(test)]
mod feat12_save_path_tests {
    use super::*;

    #[test]
    fn test_feat12_validate_safe_save_output_path_rules() {
        let dir = std::env::temp_dir().join(format!(
            "singularity_feat12_save_path_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");

        // Valid HTML, HTM, and PDF paths inside existing directory
        let valid_html = dir.join("article.html");
        let valid_htm = dir.join("legacy.HTM");
        let valid_pdf = dir.join("report.pdf");
        assert!(validate_safe_save_output_path(&valid_html.to_string_lossy(), &["html", "htm"]).is_ok());
        assert!(validate_safe_save_output_path(&valid_htm.to_string_lossy(), &[".html", ".htm"]).is_ok());
        assert!(validate_safe_save_output_path(&valid_pdf.to_string_lossy(), &["pdf"]).is_ok());

        // Extension mismatch rejected
        assert!(validate_safe_save_output_path(&valid_pdf.to_string_lossy(), &["html", "htm"]).is_err());
        assert!(validate_safe_save_output_path(&valid_html.to_string_lossy(), &["pdf"]).is_err());
        assert!(validate_safe_save_output_path(&dir.join("evil.exe").to_string_lossy(), &["html", "htm"]).is_err());
        assert!(validate_safe_save_output_path(&dir.join("noext").to_string_lossy(), &["html"]).is_err());
        assert!(validate_safe_save_output_path(&valid_html.to_string_lossy(), &[]).is_err());

        // Path traversal rejected
        assert!(validate_safe_save_output_path("../escape.html", &["html"]).is_err());
        assert!(validate_safe_save_output_path(
            &format!("{}/../escape.html", dir.to_string_lossy()),
            &["html"]
        )
        .is_err());
        assert!(validate_safe_save_output_path(r"C:\Users\test\..\escape.pdf", &["pdf"]).is_err());

        // UNC and Windows device namespaces rejected
        assert!(validate_safe_save_output_path(r"\\attacker\share\page.html", &["html"]).is_err());
        assert!(validate_safe_save_output_path("//attacker/share/page.pdf", &["pdf"]).is_err());
        assert!(validate_safe_save_output_path(r"\\?\C:\Temp\page.html", &["html"]).is_err());
        assert!(validate_safe_save_output_path(r"\\.\CON.html", &["html"]).is_err());

        // Windows reserved DOS device names rejected
        for reserved in ["CON.html", "nul.htm", "PRN.pdf", "AUX.html", "COM1.pdf", "LPT9.html"] {
            let p = dir.join(reserved);
            assert!(
                validate_safe_save_output_path(&p.to_string_lossy(), &["html", "htm", "pdf"]).is_err(),
                "reserved device name {reserved} must be rejected"
            );
        }

        // Relative paths, ADS, control chars, wildcards rejected
        assert!(validate_safe_save_output_path("relative.html", &["html"]).is_err());
        assert!(validate_safe_save_output_path(&format!("{}:stream", valid_html.to_string_lossy()), &["html"]).is_err());
        assert!(validate_safe_save_output_path(&dir.join("bad*.html").to_string_lossy(), &["html"]).is_err());
        assert!(validate_safe_save_output_path(&format!("{}\n.html", dir.join("bad").to_string_lossy()), &["html"]).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_feat12_sanitize_suggested_filename() {
        assert_eq!(
            sanitize_suggested_filename("Singularity: Docs / Guide?", "html"),
            "Singularity Docs Guide.html"
        );
        assert_eq!(
            sanitize_suggested_filename("Quarterly Report.pdf", ".pdf"),
            "Quarterly Report.pdf"
        );
        assert_eq!(
            sanitize_suggested_filename("index.HTM", "html"),
            "index.html"
        );
        assert_eq!(sanitize_suggested_filename("   ...  ", "pdf"), "page.pdf");
        assert_eq!(sanitize_suggested_filename("", "html"), "page.html");
        assert_eq!(sanitize_suggested_filename("CON", "html"), "_CON.html");
        assert_eq!(sanitize_suggested_filename("nul.txt", "pdf"), "_nul.txt.pdf");
        assert_eq!(sanitize_suggested_filename("PRN", "pdf"), "_PRN.pdf");

        let long_title = "a".repeat(200);
        let sanitized = sanitize_suggested_filename(&long_title, "html");
        assert!(sanitized.ends_with(".html"));
        assert!(sanitized.len() <= 125);
    }
}

/// Classification result for an external application URI scheme (e.g. `roblox-player:`,
/// `antigravity://`, `vscode://`, `discord://`, `steam://`, `mailto:`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalProtocolVerdict {
    /// Standard web, internal browser, or non-scheme URL that Chromium handles directly.
    NotExternal,
    /// Dangerous OS/Windows attack-surface scheme (e.g. `ms-msdt:`, `search-ms:`, `shell:`,
    /// `cmd:`, `powershell:`, `mshta:`, `smb:`) or malformed payload with control characters.
    BlockedDangerous,
    /// Valid external application protocol scheme eligible for OS registration check + prompt.
    External { scheme: String },
}

/// Validates and classifies a URL to determine whether it targets an external desktop protocol
/// handler (such as `roblox-player:`, `antigravity://`, `vscode://`, `discord://`, `steam://`,
/// `spotify://`, `zoommtg://`, `mailto:`).
///
/// Security guarantees:
/// - Built-in web/browser schemes (`http`, `https`, `ws`, `wss`, `about`, `blob`, `data`,
///   `chrome-extension`, `file`, `javascript`, etc.) return `NotExternal`.
/// - Known dangerous Windows/OS schemes (`ms-msdt`, `search-ms`, `ms-officecmd`, `shell`,
///   `cmd`, `powershell`, `mshta`, `smb`, etc.) return `BlockedDangerous`.
/// - Control characters and excessively long URLs (`> 8192` bytes) return `BlockedDangerous`.
pub fn classify_external_protocol_url(raw_url: &str) -> ExternalProtocolVerdict {
    if raw_url.bytes().any(|b| b < 0x20 || b == 0x7f) || raw_url.chars().any(|c| c.is_control()) {
        return ExternalProtocolVerdict::BlockedDangerous;
    }
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return ExternalProtocolVerdict::NotExternal;
    }
    let Some((scheme_raw, after_colon)) = trimmed.split_once(':') else {
        return ExternalProtocolVerdict::NotExternal;
    };
    if scheme_raw.is_empty()
        || scheme_raw.len() > 64
        || !scheme_raw.as_bytes()[0].is_ascii_alphabetic()
        || !scheme_raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return ExternalProtocolVerdict::NotExternal;
    }
    // Zero-allocation fast path for the overwhelming majority of standard web navigations.
    if scheme_raw.eq_ignore_ascii_case("https") || scheme_raw.eq_ignore_ascii_case("http") {
        return ExternalProtocolVerdict::NotExternal;
    }
    let scheme = scheme_raw.to_ascii_lowercase();
    if matches!(
        scheme.as_str(),
        "ws" | "wss"
            | "about"
            | "blob"
            | "data"
            | "filesystem"
            | "chrome"
            | "chrome-extension"
            | "chrome-search"
            | "chrome-untrusted"
            | "devtools"
            | "view-source"
            | "singularity"
            | "browser"
            | "ftp"
            | "sftp"
            | "file"
            | "javascript"
            | "vbscript"
    ) {
        return ExternalProtocolVerdict::NotExternal;
    }
    if matches!(
        scheme.as_str(),
        "ms-msdt"
            | "search-ms"
            | "search"
            | "ms-officecmd"
            | "ms-appinstaller"
            | "ms-cxh"
            | "ms-cxh-full"
            | "ms-availablenetworks"
            | "ms-settings"
            | "ms-word"
            | "ms-excel"
            | "ms-powerpoint"
            | "ms-access"
            | "ms-visio"
            | "ms-project"
            | "ms-publisher"
            | "mhtml"
            | "its"
            | "mk"
            | "res"
            | "shell"
            | "hcp"
            | "disk"
            | "disks"
            | "afp"
            | "smb"
            | "nfs"
            | "dav"
            | "webdav"
            | "cmd"
            | "powershell"
            | "pwsh"
            | "mshta"
            | "wscript"
            | "cscript"
            | "jscript"
            | "reg"
            | "rlogin"
            | "telnet"
            | "ldap"
            | "ldaps"
            | "jar"
            | "wyciwyg"
            | "ie.http"
            | "ie.https"
            | "microsoft-edge"
            | "edge"
    ) {
        return ExternalProtocolVerdict::BlockedDangerous;
    }
    if after_colon.is_empty()
        || trimmed.len() > 8192
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return ExternalProtocolVerdict::BlockedDangerous;
    }
    ExternalProtocolVerdict::External { scheme }
}

/// Extracts a normalized `scheme://host[:port]` origin from an HTTP(S) page URL for attributing
/// external protocol launch prompts and per-origin "Always allow" grants.
pub fn extract_protocol_request_origin(page_url: &str) -> String {
    let trimmed = page_url.trim();
    let scheme = if trimmed.len() >= 8 && trimmed.as_bytes()[..8].eq_ignore_ascii_case(b"https://") {
        "https"
    } else if trimmed.len() >= 7 && trimmed.as_bytes()[..7].eq_ignore_ascii_case(b"http://") {
        "http"
    } else {
        return String::new();
    };
    let Ok((host, port)) = parse_http_url_authority(trimmed) else {
        return String::new();
    };
    let default_port = if scheme == "https" { 443 } else { 80 };
    if port == default_port {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

const EXTERNAL_PROTOCOLS_ALLOWLIST_FILE: &str = "external_protocols.json";
const MAX_EXTERNAL_PROTOCOL_ORIGINS: usize = 256;
const MAX_EXTERNAL_PROTOCOL_SCHEMES_PER_ORIGIN: usize = 32;

fn load_external_protocol_allowlist(
    root_dir: &Path,
) -> std::collections::BTreeMap<String, Vec<String>> {
    const MAX_ALLOWLIST_BYTES: u64 = 256 * 1024;
    let path = root_dir.join(EXTERNAL_PROTOCOLS_ALLOWLIST_FILE);
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return std::collections::BTreeMap::new();
    };
    if is_symlink_or_reparse_point(&meta)
        || !meta.file_type().is_file()
        || meta.len() > MAX_ALLOWLIST_BYTES
    {
        return std::collections::BTreeMap::new();
    }
    let Ok(file) = std::fs::File::open(&path) else {
        return std::collections::BTreeMap::new();
    };
    let Ok(fmeta) = file.metadata() else {
        return std::collections::BTreeMap::new();
    };
    if !fmeta.is_file() || fmeta.len() > MAX_ALLOWLIST_BYTES {
        return std::collections::BTreeMap::new();
    }
    let mut raw = Vec::with_capacity((fmeta.len() as usize).min(MAX_ALLOWLIST_BYTES as usize));
    if file
        .take(MAX_ALLOWLIST_BYTES + 1)
        .read_to_end(&mut raw)
        .is_err()
        || raw.len() as u64 > MAX_ALLOWLIST_BYTES
    {
        return std::collections::BTreeMap::new();
    }
    serde_json::from_slice::<std::collections::BTreeMap<String, Vec<String>>>(&raw)
        .unwrap_or_default()
}

/// Returns `true` if the user previously chose "Always allow" for `(origin, scheme)`.
pub fn is_external_protocol_allowed_for_origin(
    root_dir: &Path,
    origin: &str,
    scheme: &str,
) -> bool {
    let norm_origin = origin.trim().to_ascii_lowercase();
    let norm_scheme = scheme.trim();
    if norm_origin.is_empty() || norm_scheme.is_empty() {
        return false;
    }
    let map = load_external_protocol_allowlist(root_dir);
    map.get(&norm_origin)
        .is_some_and(|schemes| schemes.iter().any(|s| s.eq_ignore_ascii_case(norm_scheme)))
}

/// Atomically persists an `(origin, scheme)` external protocol auto-launch grant on disk.
pub fn remember_external_protocol_for_origin(
    root_dir: &Path,
    origin: &str,
    scheme: &str,
) -> std::io::Result<()> {
    let norm_origin = origin.trim().to_ascii_lowercase();
    let norm_scheme = scheme.trim().to_ascii_lowercase();
    if norm_origin.is_empty() || norm_scheme.is_empty() {
        return Ok(());
    }
    // Never persist built-in or dangerous OS protocol schemes into the auto-launch allowlist.
    let probe = format!("{norm_scheme}:x");
    if !matches!(
        classify_external_protocol_url(&probe),
        ExternalProtocolVerdict::External { .. }
    ) {
        return Ok(());
    }
    let mut map = load_external_protocol_allowlist(root_dir);
    if !map.contains_key(&norm_origin) && map.len() >= MAX_EXTERNAL_PROTOCOL_ORIGINS {
        if let Some(first_key) = map.keys().next().cloned() {
            map.remove(&first_key);
        }
    }
    let entry = map.entry(norm_origin).or_default();
    if !entry.iter().any(|s| s.eq_ignore_ascii_case(&norm_scheme)) {
        if entry.len() >= MAX_EXTERNAL_PROTOCOL_SCHEMES_PER_ORIGIN {
            entry.remove(0);
        }
        entry.push(norm_scheme);
    }
    std::fs::create_dir_all(root_dir)?;
    let target = root_dir.join(EXTERNAL_PROTOCOLS_ALLOWLIST_FILE);
    let json = serde_json::to_vec_pretty(&map)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    atomic_write_file_safe(&target, &json).map_err(std::io::Error::other)?;
    Ok(())
}

#[cfg(test)]
mod external_protocol_tests {
    use super::*;

    #[test]
    fn test_classify_external_protocol_url_allows_real_apps_and_blocks_dangerous_schemes() {
        assert_eq!(
            classify_external_protocol_url(
                "roblox-player:1+launchmode:play+gameinfo:abc+launchtime:123"
            ),
            ExternalProtocolVerdict::External {
                scheme: "roblox-player".to_string()
            }
        );
        assert_eq!(
            classify_external_protocol_url("antigravity://oauth/callback?code=xyz&state=123"),
            ExternalProtocolVerdict::External {
                scheme: "antigravity".to_string()
            }
        );
        assert_eq!(
            classify_external_protocol_url("VSCode://vscode.github-authentication/did-authenticate"),
            ExternalProtocolVerdict::External {
                scheme: "vscode".to_string()
            }
        );
        assert_eq!(
            classify_external_protocol_url("discord://-/channels/@me"),
            ExternalProtocolVerdict::External {
                scheme: "discord".to_string()
            }
        );
        assert_eq!(
            classify_external_protocol_url("steam://rungameid/730"),
            ExternalProtocolVerdict::External {
                scheme: "steam".to_string()
            }
        );
        assert_eq!(
            classify_external_protocol_url("mailto:hello@example.com"),
            ExternalProtocolVerdict::External {
                scheme: "mailto".to_string()
            }
        );

        // Built-in / web schemes must remain NotExternal
        for web in [
            "https://www.roblox.com/games/123",
            "http://127.0.0.1:8080/callback",
            "about:blank",
            "blob:https://example.com/uuid",
            "data:text/html,hi",
            "chrome-extension://abcdef/popup.html",
            "javascript:void(0)",
            "file:///C:/Windows/win.ini",
            "singularity://settings",
        ] {
            assert_eq!(
                classify_external_protocol_url(web),
                ExternalProtocolVerdict::NotExternal,
                "expected NotExternal for {web}"
            );
        }

        // Dangerous Windows / OS schemes must be hard-blocked
        for bad in [
            "ms-msdt:/id PCWDiagnostic /skip force",
            "search-ms:query=calc",
            "ms-officecmd:ofe|u|https://evil.test/a.docx",
            "shell:AppsFolder",
            "cmd:/c calc.exe",
            "powershell:-enc AAA",
            "mshta:http://evil.test/x.hta",
            "smb://evil.test/share",
            "antigravity://bad\r\ninject",
            "roblox-player:",
        ] {
            assert_eq!(
                classify_external_protocol_url(bad),
                ExternalProtocolVerdict::BlockedDangerous,
                "expected BlockedDangerous for {bad}"
            );
        }
    }

    #[test]
    fn test_extract_protocol_request_origin_and_allowlist_roundtrip() {
        assert_eq!(
            extract_protocol_request_origin("https://www.roblox.com/games/123/Play?ref=home"),
            "https://www.roblox.com"
        );
        assert_eq!(
            extract_protocol_request_origin("http://localhost:3000/auth/callback"),
            "http://localhost:3000"
        );
        assert_eq!(extract_protocol_request_origin("about:blank"), "");

        let dir = std::env::temp_dir().join(format!(
            "singularity_ext_proto_test_{}_{}",
            std::process::id(),
            unix_now()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!is_external_protocol_allowed_for_origin(
            &dir,
            "https://www.roblox.com",
            "roblox-player"
        ));
        remember_external_protocol_for_origin(&dir, "https://www.roblox.com", "roblox-player")
            .expect("remember grant");
        assert!(is_external_protocol_allowed_for_origin(
            &dir,
            "HTTPS://WWW.ROBLOX.COM",
            "ROBLOX-PLAYER"
        ));
        assert!(!is_external_protocol_allowed_for_origin(
            &dir,
            "https://evil.example",
            "roblox-player"
        ));
        // Dangerous schemes must never be persisted into the allowlist
        remember_external_protocol_for_origin(&dir, "https://www.roblox.com", "ms-msdt")
            .expect("dangerous scheme ignored");
        assert!(!is_external_protocol_allowed_for_origin(
            &dir,
            "https://www.roblox.com",
            "ms-msdt"
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_http_authority_and_header_smuggling_hardening() {
        // Strict RFC 1123 host label and raw control-char validation
        for bad in [
            "https://.example.com/",
            "https://a..example.com/",
            "https://-evil.com/",
            "https://evil-.com/",
            "https://example.com/\r\n",
            "https://example.com/\0",
        ] {
            assert!(
                parse_http_url_authority(bad).is_err(),
                "expected authority parser to reject {bad:?}"
            );
        }
        assert_eq!(
            parse_http_url_authority("https://sub-1.example.com./ok"),
            Ok(("sub-1.example.com".to_string(), 443))
        );

        // Multiple Connection headers must merge rather than overwriting `close`, and non-tchar header names must fail
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let cfg = ServerConfig::new(addr.port());
        let client = std::thread::spawn(move || {
            let mut s = TcpStream::connect(addr).expect("connect");
            let req = concat!(
                "GET /api/state HTTP/1.1\r\n",
                "Host: 127.0.0.1\r\n",
                "Connection: close\r\n",
                "Connection: keep-alive\r\n\r\n"
            );
            s.write_all(req.as_bytes()).expect("write");
        });
        let (mut srv, _) = listener.accept().expect("accept");
        let mut residual = Zeroizing::new(Vec::new());
        let parsed = read_http_request(&mut srv, Duration::from_secs(2), &cfg, &mut residual)
            .map_err(|e| e.status)
            .expect("ok")
            .expect("some");
        assert!(parsed
            .headers
            .get("connection")
            .is_some_and(|c| c.split(',').any(|t| t.trim().eq_ignore_ascii_case("close"))));
        client.join().expect("join");

        let listener2 = TcpListener::bind("127.0.0.1:0").expect("bind2");
        let addr2 = listener2.local_addr().expect("addr2");
        let cfg2 = ServerConfig::new(addr2.port());
        let client2 = std::thread::spawn(move || {
            let mut s = TcpStream::connect(addr2).expect("connect2");
            let bad = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nBad(Name): 1\r\n\r\n";
            s.write_all(bad).expect("write2");
        });
        let (mut srv2, _) = listener2.accept().expect("accept2");
        let mut residual2 = Zeroizing::new(Vec::new());
        let err = read_http_request(&mut srv2, Duration::from_secs(2), &cfg2, &mut residual2)
            .err()
            .expect("non-tchar header name must fail");
        assert_eq!(err.status, "400 Bad Request");
        client2.join().expect("join2");
    }
}



