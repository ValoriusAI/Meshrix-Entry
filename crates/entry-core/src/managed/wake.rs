//! WebSocket wake waiter for idle managed endpoints.
//!
//! Parks on `GET /api/endpoints/worker/wake` (`Upgrade: websocket`) with
//! periodic `"ping"` keepalives and wakes on server notifications. Falls back
//! to `Unsupported` when a server or test harness only implements HTTP
//! long-polling.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use rand::RngCore as _;
use rustls::pki_types::{pem::PemObject as _, CertificateDer, ServerName};
use url::Url;

#[cfg(unix)]
use std::os::unix::io::{AsRawFd, RawFd};

use crate::error::{entry_error, Result};

use super::config::WakeSettings;
use super::wire::{ManagedErrorBody, DEVICE_CREDENTIAL_HEADER};

/// Cross-thread interrupt handle for waking an idle `poll()`-parked WebSocket
/// waiter immediately on shutdown or settings reload without periodic spin
/// timeouts.
#[derive(Debug)]
pub struct WakeSignal {
    #[cfg(unix)]
    read_fd: RawFd,
    #[cfg(unix)]
    write_fd: RawFd,
    #[cfg(not(unix))]
    _marker: (),
}

impl WakeSignal {
    #[cfg(unix)]
    pub fn new() -> io::Result<Self> {
        let mut fds = [-1 as libc::c_int; 2];
        // SAFETY: `fds` is a valid 2-element array for `pipe(2)`.
        #[allow(unsafe_code)]
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        for fd in fds {
            // SAFETY: `fd` is a freshly created open pipe descriptor.
            #[allow(unsafe_code)]
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if flags >= 0 {
                // SAFETY: `fd` is a freshly created open pipe descriptor and `flags` came from `F_GETFD`.
                #[allow(unsafe_code)]
                let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
            }
            // SAFETY: `fd` is a freshly created open pipe descriptor.
            #[allow(unsafe_code)]
            let status = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if status >= 0 {
                // SAFETY: `fd` is a freshly created open pipe descriptor and `status` came from `F_GETFL`.
                #[allow(unsafe_code)]
                let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, status | libc::O_NONBLOCK) };
            }
        }
        Ok(Self {
            read_fd: fds[0],
            write_fd: fds[1],
        })
    }

    #[cfg(not(unix))]
    pub fn new() -> io::Result<Self> {
        Ok(Self { _marker: () })
    }

    /// Wake any thread currently parked in `poll()` on this signal. Safe to
    /// call multiple times and from any thread.
    #[cfg(unix)]
    pub fn wake(&self) {
        let byte: u8 = 1;
        // SAFETY: `write_fd` is open for the lifetime of `self` and non-blocking.
        #[allow(unsafe_code)]
        let _ = unsafe {
            libc::write(
                self.write_fd,
                (&byte as *const u8).cast::<libc::c_void>(),
                1,
            )
        };
    }

    #[cfg(not(unix))]
    pub fn wake(&self) {}

    #[cfg(unix)]
    fn drain(&self) {
        let mut buf = [0u8; 64];
        loop {
            // SAFETY: `read_fd` is open for the lifetime of `self` and non-blocking.
            #[allow(unsafe_code)]
            let n = unsafe { libc::read(self.read_fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
        }
    }

    #[cfg(unix)]
    fn read_fd(&self) -> RawFd {
        self.read_fd
    }
}

#[cfg(unix)]
impl Drop for WakeSignal {
    fn drop(&mut self) {
        // SAFETY: `self` owns both descriptors exclusively.
        #[allow(unsafe_code)]
        unsafe {
            libc::close(self.read_fd);
            libc::close(self.write_fd);
        }
    }
}

const MAX_HEADER_BYTES: usize = 8 * 1024;
const MAX_FRAME_PAYLOAD: usize = 4 * 1024;
const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeWaitOutcome {
    Woken,
    Stopped,
    Disconnected,
    Unsupported,
}

#[derive(Clone)]
pub(crate) struct WakeConfig {
    pub origin: String,
    pub device_credential: Option<String>,
    pub tls_config: Arc<rustls::ClientConfig>,
    pub allow_loopback_http: bool,
}

pub(crate) fn build_tls_config(private_ca_pem: Option<&str>) -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        if let Err(err) = roots.add(cert) {
            tracing::debug!(%err, "skipping invalid native root certificate");
        }
    }
    if let Some(pem) = private_ca_pem {
        let mut added = false;
        for item in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            let cert = item.map_err(|e| {
                entry_error(
                    "managed_tls_ca_invalid",
                    "The managed private CA could not be parsed.",
                )
                .caused_by(e)
            })?;
            roots.add(cert).map_err(|e| {
                entry_error(
                    "managed_tls_ca_invalid",
                    "The managed private CA could not be trusted.",
                )
                .caused_by(e)
            })?;
            added = true;
        }
        if !added {
            return Err(entry_error(
                "managed_tls_ca_invalid",
                "The managed private CA contained no certificate.",
            ));
        }
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            entry_error("managed_tls_ca_invalid", "TLS configuration failed.").caused_by(e)
        })?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // RFC 6455 Upgrade requires HTTP/1.1 negotiation over TLS.
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

trait ReadWriteTimeout: Read + Write {
    fn set_read_timeout(&mut self, dur: Option<Duration>) -> io::Result<()>;
    #[cfg(unix)]
    fn raw_fd(&self) -> RawFd;
    fn has_buffered_plaintext(&mut self) -> bool;
}

impl ReadWriteTimeout for TcpStream {
    fn set_read_timeout(&mut self, dur: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, dur)
    }

    #[cfg(unix)]
    fn raw_fd(&self) -> RawFd {
        self.as_raw_fd()
    }

    fn has_buffered_plaintext(&mut self) -> bool {
        false
    }
}

impl ReadWriteTimeout for rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
    fn set_read_timeout(&mut self, dur: Option<Duration>) -> io::Result<()> {
        self.sock.set_read_timeout(dur)
    }

    #[cfg(unix)]
    fn raw_fd(&self) -> RawFd {
        self.sock.as_raw_fd()
    }

    fn has_buffered_plaintext(&mut self) -> bool {
        self.conn
            .process_new_packets()
            .map(|state| state.plaintext_bytes_to_read() > 0)
            .unwrap_or(false)
    }
}

fn connect_addr(host: &str, port: u16, settings: WakeSettings) -> io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
    let mut last_err = None;
    let timeout = Duration::from_millis(settings.connect_timeout_ms);
    let handshake = Duration::from_millis(settings.handshake_timeout_ms);
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                if let Err(err) = stream.set_nodelay(true) {
                    tracing::debug!(%err, "failed to enable TCP_NODELAY on wake stream");
                }
                stream.set_read_timeout(Some(handshake))?;
                stream.set_write_timeout(Some(handshake))?;
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no socket address")))
}

fn bypasses_proxy(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = host
        .trim_matches(|c| c == '[' || c == ']')
        .parse::<IpAddr>()
    {
        if ip.is_loopback() {
            return true;
        }
    }
    let raw = std::env::var("NO_PROXY")
        .or_else(|_| std::env::var("no_proxy"))
        .unwrap_or_default();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if entry == "*" || host.eq_ignore_ascii_case(entry) {
            return true;
        }
        let suffix = entry.strip_prefix('.').unwrap_or(entry);
        if host.len() > suffix.len()
            && host
                .to_ascii_lowercase()
                .ends_with(&format!(".{}", suffix.to_ascii_lowercase()))
        {
            return true;
        }
    }
    false
}

fn configured_proxy_url() -> Option<Url> {
    for key in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        if let Ok(raw) = std::env::var(key) {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(url) = Url::parse(trimmed) {
                return Some(url);
            }
        }
    }
    None
}

fn percent_decode_userinfo(value: &str) -> io::Result<Vec<u8>> {
    fn hex_value(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }

    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "proxy credential contains an incomplete percent escape",
                ));
            }
            let Some(high) = hex_value(bytes[index + 1]) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "proxy credential contains an invalid percent escape",
                ));
            };
            let Some(low) = hex_value(bytes[index + 2]) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "proxy credential contains an invalid percent escape",
                ));
            };
            decoded.push((high << 4) | low);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    Ok(decoded)
}

fn proxy_credentials(proxy_url: &Url) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let username = percent_decode_userinfo(proxy_url.username())?;
    let password = proxy_url
        .password()
        .map(percent_decode_userinfo)
        .transpose()?
        .unwrap_or_default();
    if username.is_empty() && password.is_empty() {
        return Ok(None);
    }
    Ok(Some((username, password)))
}

fn proxy_authorization_header(proxy_url: &Url) -> io::Result<String> {
    let Some((username, password)) = proxy_credentials(proxy_url)? else {
        return Ok(String::new());
    };
    let mut user_pass = username;
    user_pass.push(b':');
    user_pass.extend_from_slice(&password);
    let token = base64::engine::general_purpose::STANDARD.encode(user_pass);
    Ok(format!("Proxy-Authorization: Basic {token}\r\n"))
}

fn connect_via_http_proxy(
    proxy_url: &Url,
    host: &str,
    port: u16,
    settings: WakeSettings,
) -> io::Result<TcpStream> {
    let proxy_host = proxy_url
        .host_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "HTTP proxy URL has no host"))?;
    let proxy_port = proxy_url.port_or_known_default().unwrap_or(8080);
    let mut tunnel = connect_addr(proxy_host, proxy_port, settings)?;
    let authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let authorization = proxy_authorization_header(proxy_url)?;
    let req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n{authorization}\r\n"
    );
    tunnel.write_all(req.as_bytes())?;
    tunnel.flush()?;

    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        match tunnel.read(&mut byte) {
            Ok(1) => {
                buf.push(byte[0]);
                if buf.ends_with(b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf);
                    if head.starts_with("HTTP/1.1 200 ") || head.starts_with("HTTP/1.0 200 ") {
                        return Ok(tunnel);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "HTTP proxy CONNECT request was rejected",
                    ));
                }
                if buf.len() >= MAX_HEADER_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "HTTP proxy CONNECT response exceeded the header limit",
                    ));
                }
            }
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "HTTP proxy closed during CONNECT",
                ))
            }
            Ok(_) => unreachable!(),
            Err(err) => return Err(err),
        }
    }
}

fn socks5_error(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}

fn connect_via_socks5_proxy(
    proxy_url: &Url,
    host: &str,
    port: u16,
    settings: WakeSettings,
) -> io::Result<TcpStream> {
    let proxy_host = proxy_url.host_str().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "SOCKS5 proxy URL has no host")
    })?;
    let proxy_port = proxy_url.port_or_known_default().unwrap_or(1080);
    let credentials = proxy_credentials(proxy_url)?;
    let has_credentials = credentials.is_some();
    if let Some((username, password)) = &credentials {
        if username.len() > 255 || password.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SOCKS5 credentials exceed 255 bytes",
            ));
        }
    }
    let mut stream = connect_addr(proxy_host, proxy_port, settings)?;

    let greeting = if has_credentials {
        vec![0x05, 0x02, 0x00, 0x02]
    } else {
        vec![0x05, 0x01, 0x00]
    };
    stream.write_all(&greeting)?;
    stream.flush()?;
    let mut method_reply = [0u8; 2];
    stream.read_exact(&mut method_reply)?;
    if method_reply[0] != 0x05 {
        return Err(socks5_error(
            "SOCKS5 proxy returned an invalid method reply",
        ));
    }
    match method_reply[1] {
        0x00 => {}
        0x02 => {
            let Some((username, password)) = credentials.as_ref() else {
                return Err(socks5_error(
                    "SOCKS5 proxy selected username/password authentication without offered credentials",
                ));
            };
            let mut auth = Vec::with_capacity(3 + username.len() + password.len());
            auth.push(0x01);
            auth.push(username.len() as u8);
            auth.extend_from_slice(username);
            auth.push(password.len() as u8);
            auth.extend_from_slice(password);
            stream.write_all(&auth)?;
            stream.flush()?;
            let mut auth_reply = [0u8; 2];
            stream.read_exact(&mut auth_reply)?;
            if auth_reply[0] != 0x01 || auth_reply[1] != 0x00 {
                return Err(socks5_error(
                    "SOCKS5 proxy rejected username/password authentication",
                ));
            }
        }
        0xff => {
            return Err(socks5_error(
                "SOCKS5 proxy accepted no authentication methods",
            ))
        }
        method => {
            return Err(socks5_error(format!(
                "SOCKS5 proxy selected unsupported authentication method {method:#04x}"
            )))
        }
    }

    let clean_host = host.trim_matches(|c| c == '[' || c == ']');
    let mut request = vec![0x05, 0x01, 0x00];
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(addr) => {
                request.push(0x01);
                request.extend_from_slice(&addr.octets());
            }
            IpAddr::V6(addr) => {
                request.push(0x04);
                request.extend_from_slice(&addr.octets());
            }
        }
    } else {
        let domain = clean_host.as_bytes();
        if domain.is_empty() || domain.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SOCKS5 target domain length is outside 1..=255 bytes",
            ));
        }
        request.push(0x03);
        request.push(domain.len() as u8);
        request.extend_from_slice(domain);
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request)?;
    stream.flush()?;

    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply)?;
    if reply[0] != 0x05 {
        return Err(socks5_error(
            "SOCKS5 proxy returned an invalid connect reply",
        ));
    }
    if reply[1] != 0x00 {
        return Err(socks5_error(format!(
            "SOCKS5 proxy CONNECT failed with reply code {:#04x}",
            reply[1]
        )));
    }
    match reply[3] {
        0x01 => {
            let mut bound = [0u8; 6];
            stream.read_exact(&mut bound)?;
        }
        0x04 => {
            let mut bound = [0u8; 18];
            stream.read_exact(&mut bound)?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            let mut bound = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut bound)?;
        }
        atyp => {
            return Err(socks5_error(format!(
                "SOCKS5 proxy returned invalid address type {atyp:#04x}"
            )))
        }
    }
    Ok(stream)
}

fn connect_https_tcp(host: &str, port: u16, settings: WakeSettings) -> io::Result<TcpStream> {
    if !bypasses_proxy(host) {
        if let Some(proxy_url) = configured_proxy_url() {
            match proxy_url.scheme() {
                "http" => return connect_via_http_proxy(&proxy_url, host, port, settings),
                "socks5" | "socks5h" => {
                    return connect_via_socks5_proxy(&proxy_url, host, port, settings)
                }
                _ => {}
            }
        }
    }
    connect_addr(host, port, settings)
}

/// Minimal RFC 3174 SHA-1 used exclusively for RFC 6455 `Sec-WebSocket-Accept`.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn expected_accept(ws_key: &str) -> String {
    let mut input = Vec::with_capacity(ws_key.len() + WS_GUID.len());
    input.extend_from_slice(ws_key.as_bytes());
    input.extend_from_slice(WS_GUID);
    base64::engine::general_purpose::STANDARD.encode(sha1_digest(&input))
}

fn write_masked_frame(
    stream: &mut dyn ReadWriteTimeout,
    opcode: u8,
    payload: &[u8],
) -> io::Result<()> {
    let mut header = Vec::with_capacity(14 + payload.len());
    header.push(0x80 | (opcode & 0x0f));
    if payload.len() < 126 {
        header.push(0x80 | (payload.len() as u8));
    } else {
        header.push(0x80 | 126);
        header.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    let mut mask = [0u8; 4];
    rand::rng().fill_bytes(&mut mask);
    header.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        header.push(b ^ mask[i & 3]);
    }
    stream.write_all(&header)?;
    stream.flush()
}

struct BufferedSocket {
    stream: Box<dyn ReadWriteTimeout>,
    buf: Vec<u8>,
    pos: usize,
}

impl BufferedSocket {
    fn read_more(&mut self) -> io::Result<()> {
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos > 4096 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        let mut chunk = [0u8; 1024];
        let n = self.stream.read(&mut chunk)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if let Some(bytes) = chunk.get(..n) {
            self.buf.extend_from_slice(bytes);
        }
        Ok(())
    }

    // Parse without blocking so even a slow partial frame returns control
    // to the keepalive deadline check after every socket read.
    fn take_frame(&mut self) -> io::Result<Option<(u8, Vec<u8>)>> {
        let rest = self.buf.get(self.pos..).unwrap_or(&[]);
        let Some(&[b0, b1, ..]) = Some(rest).filter(|s| s.len() >= 2) else {
            return Ok(None);
        };
        let opcode = b0 & 0x0f;
        let masked = (b1 & 0x80) != 0;
        let mut header_len = 2usize;
        let mut payload_len = usize::from(b1 & 0x7f);
        if payload_len == 126 {
            header_len += 2;
            let Some(ext) = rest.get(2..4).and_then(|s| s.first_chunk::<2>()) else {
                return Ok(None);
            };
            payload_len = usize::from(u16::from_be_bytes(*ext));
        } else if payload_len == 127 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized frame",
            ));
        }
        if payload_len > MAX_FRAME_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame exceeds cap",
            ));
        }
        let mask_len = if masked { 4 } else { 0 };
        let total = header_len + mask_len + payload_len;
        let Some(frame) = rest.get(..total) else {
            return Ok(None);
        };
        let payload_slice = frame
            .get(header_len + mask_len..total)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated frame payload"))?;
        let mut payload = payload_slice.to_vec();
        if masked {
            let mask = frame
                .get(header_len..header_len + 4)
                .and_then(|s| s.first_chunk::<4>())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated mask key"))?;
            for (i, b) in payload.iter_mut().enumerate() {
                if let Some(m) = mask.get(i & 3) {
                    *b ^= *m;
                }
            }
        }
        self.pos += total;
        Ok(Some((opcode, payload)))
    }
}

#[cfg(test)]
pub(crate) fn wait_for_wake_blocking(
    cfg: &WakeConfig,
    stop: &AtomicBool,
    settings: impl Fn() -> WakeSettings,
) -> Result<WakeWaitOutcome> {
    wait_for_wake_with_signal(cfg, stop, None, settings)
}

pub(crate) fn wait_for_wake_with_signal(
    cfg: &WakeConfig,
    stop: &AtomicBool,
    signal: Option<&WakeSignal>,
    settings: impl Fn() -> WakeSettings,
) -> Result<WakeWaitOutcome> {
    if stop.load(Ordering::SeqCst) {
        return Ok(WakeWaitOutcome::Stopped);
    }
    let Some(credential) = cfg.device_credential.as_deref() else {
        return Ok(WakeWaitOutcome::Unsupported);
    };
    let parsed = Url::parse(&cfg.origin).map_err(|e| {
        entry_error("managed_origin_invalid", "Invalid managed origin.").caused_by(e)
    })?;
    let host = parsed
        .host_str()
        .ok_or_else(|| entry_error("managed_origin_invalid", "Managed origin has no host."))?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| entry_error("managed_origin_invalid", "Managed origin has no port."))?;

    let mut stream: Box<dyn ReadWriteTimeout> = match parsed.scheme() {
        "https" => {
            let tcp = connect_https_tcp(host, port, settings()).map_err(|e| {
                entry_error(
                    "managed_transport_unavailable",
                    "The managed wake connection failed.",
                )
                .caused_by(e)
            })?;
            let clean_host = host.trim_matches(|c| c == '[' || c == ']').to_string();
            let server_name = ServerName::try_from(clean_host).map_err(|e| {
                entry_error("managed_origin_invalid", "Invalid TLS server name.").caused_by(e)
            })?;
            let conn = rustls::ClientConnection::new(cfg.tls_config.clone(), server_name).map_err(
                |e| {
                    entry_error(
                        "managed_transport_unavailable",
                        "TLS initialization failed.",
                    )
                    .caused_by(e)
                },
            )?;
            Box::new(rustls::StreamOwned::new(conn, tcp))
        }
        "http" if cfg.allow_loopback_http => {
            let tcp = connect_addr(host, port, settings()).map_err(|e| {
                entry_error(
                    "managed_transport_unavailable",
                    "The managed wake connection failed.",
                )
                .caused_by(e)
            })?;
            Box::new(tcp)
        }
        _ => return Ok(WakeWaitOutcome::Unsupported),
    };

    let mut key_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut key_bytes);
    let ws_key = base64::engine::general_purpose::STANDARD.encode(key_bytes);
    let authority = match parsed.port() {
        Some(explicit) => format!("{host}:{explicit}"),
        None => host.to_string(),
    };
    let req = format!(
        "GET /api/endpoints/worker/wake HTTP/1.1\r\n\
         Host: {authority}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Cache-Control: no-store\r\n\
         {DEVICE_CREDENTIAL_HEADER}: {credential}\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).map_err(|e| {
        entry_error(
            "managed_transport_unavailable",
            "Failed to send wake upgrade.",
        )
        .caused_by(e)
    })?;
    stream.flush().map_err(|e| {
        entry_error(
            "managed_transport_unavailable",
            "Failed to flush wake upgrade.",
        )
        .caused_by(e)
    })?;

    let mut raw = Vec::with_capacity(512);
    let header_end = loop {
        let mut chunk = [0u8; 512];
        let n = stream.read(&mut chunk).map_err(|e| {
            entry_error(
                "managed_transport_unavailable",
                "Failed reading wake upgrade.",
            )
            .caused_by(e)
        })?;
        if n == 0 {
            return Err(entry_error(
                "managed_transport_unavailable",
                "Wake upgrade closed before response.",
            ));
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(idx) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break idx + 4;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err(entry_error(
                "managed_response_invalid",
                "Wake upgrade headers exceeded limit.",
            ));
        }
    };

    let head_str = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    if status == 404 || status == 405 {
        return Ok(WakeWaitOutcome::Unsupported);
    }
    if status != 101 {
        let mut content_len = 0usize;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap_or(0).min(4096);
                }
            }
        }
        let mut body = raw[header_end..].to_vec();
        while body.len() < content_len {
            let mut tmp = [0u8; 512];
            match stream.read(&mut tmp) {
                Ok(0) | Err(_) => break,
                Ok(n) => body.extend_from_slice(&tmp[..n]),
            }
        }
        if status == 401 {
            return Err(entry_error(
                "managed_device_credential_invalid",
                "The managed device credential is not valid.",
            ));
        }
        if status == 403 {
            if let Ok(parsed_err) = serde_json::from_slice::<ManagedErrorBody>(&body) {
                if let Some(code) = parsed_err.code {
                    if code == "managed_device_credential_invalid"
                        || code == "managed_endpoint_revoked"
                    {
                        return Err(entry_error(
                            code,
                            parsed_err
                                .error
                                .unwrap_or_else(|| "Managed endpoint credential rejected.".into()),
                        ));
                    }
                }
            }
            return Ok(WakeWaitOutcome::Unsupported);
        }
        return Err(entry_error(
            "managed_transport_unavailable",
            "The managed wake endpoint is temporarily unavailable.",
        ));
    }

    let mut saw_upgrade = false;
    let mut saw_accept = false;
    let want_accept = expected_accept(&ws_key);
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("websocket") {
                saw_upgrade = true;
            } else if k.eq_ignore_ascii_case("sec-websocket-accept") && v == want_accept {
                saw_accept = true;
            }
        }
    }
    if !saw_upgrade || !saw_accept {
        return Err(entry_error(
            "managed_response_invalid",
            "The WebSocket upgrade handshake was invalid.",
        ));
    }

    let trailing = raw[header_end..].to_vec();
    let mut read_slice = Duration::ZERO;
    let mut sock = BufferedSocket {
        stream,
        buf: trailing,
        pos: 0,
    };

    let mut last_ping = Instant::now();
    let mut awaiting_pong = false;

    loop {
        if stop.load(Ordering::SeqCst) {
            if let Err(err) = write_masked_frame(&mut *sock.stream, 0x8, &1000u16.to_be_bytes()) {
                tracing::debug!(%err, "failed sending close frame on stop");
            }
            return Ok(WakeWaitOutcome::Stopped);
        }

        let wake = settings();
        let interval = Duration::from_millis(if awaiting_pong {
            wake.pong_timeout_ms
        } else {
            wake.ping_interval_ms
        });
        let remaining = interval.saturating_sub(last_ping.elapsed());
        if remaining.is_zero() {
            if awaiting_pong || write_masked_frame(&mut *sock.stream, 0x1, b"ping").is_err() {
                return Ok(WakeWaitOutcome::Disconnected);
            }
            last_ping = Instant::now();
            awaiting_pong = true;
            continue;
        }
        match sock.take_frame() {
            Ok(Some((opcode, payload))) => match opcode {
                0x1 => {
                    let text = String::from_utf8_lossy(&payload);
                    if text == "pong" {
                        awaiting_pong = false;
                        continue;
                    }
                    if text.contains("\"revoked\"") {
                        return Err(entry_error(
                            "managed_endpoint_revoked",
                            "The managed endpoint was revoked.",
                        ));
                    }
                    if text.contains("\"wake\"") {
                        if let Err(err) =
                            write_masked_frame(&mut *sock.stream, 0x8, &1000u16.to_be_bytes())
                        {
                            tracing::debug!(%err, "failed sending close frame on wake");
                        }
                        return Ok(WakeWaitOutcome::Woken);
                    }
                }
                0x8 => {
                    if let Some(bytes) = payload.first_chunk::<2>() {
                        let code = u16::from_be_bytes(*bytes);
                        if code == 4003 {
                            return Err(entry_error(
                                "managed_endpoint_revoked",
                                "The managed endpoint was revoked.",
                            ));
                        }
                    }
                    return Ok(WakeWaitOutcome::Disconnected);
                }
                0x9 if payload.len() <= 125 => {
                    if let Err(err) = write_masked_frame(&mut *sock.stream, 0xA, &payload) {
                        tracing::debug!(%err, "failed sending websocket pong frame");
                    }
                }
                0xA => {}
                _ => {}
            },
            Ok(None) => {
                if sock.stream.has_buffered_plaintext() {
                    if let Err(error) = sock.read_more() {
                        if !matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) {
                            return Ok(WakeWaitOutcome::Disconnected);
                        }
                    }
                    continue;
                }
                #[cfg(unix)]
                {
                    // When an explicit interrupt self-pipe is attached, block in
                    // poll(2) for the full remaining ping/pong deadline so an
                    // idle daemon incurs zero intermediate thread wakeups.
                    let wait = if signal.is_some() {
                        remaining.max(Duration::from_millis(1))
                    } else {
                        Duration::from_millis(wake.read_slice_ms)
                            .min(remaining.max(Duration::from_millis(1)))
                    };
                    let timeout_ms = wait.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
                    let mut fds = [
                        libc::pollfd {
                            fd: sock.stream.raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        },
                        libc::pollfd {
                            fd: signal.map_or(-1, WakeSignal::read_fd),
                            events: libc::POLLIN,
                            revents: 0,
                        },
                    ];
                    let nfds: libc::nfds_t = if signal.is_some() { 2 } else { 1 };
                    // SAFETY: `fds` holds `nfds` valid `pollfd` entries.
                    #[allow(unsafe_code)]
                    let ready = unsafe { libc::poll(fds.as_mut_ptr(), nfds, timeout_ms) };
                    if ready < 0 {
                        if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Ok(WakeWaitOutcome::Disconnected);
                    }
                    if ready == 0 {
                        continue;
                    }
                    if let Some(sig) = signal {
                        if (fds[1].revents & libc::POLLIN) != 0 {
                            sig.drain();
                            if (fds[0].revents
                                & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL))
                                == 0
                            {
                                continue;
                            }
                        }
                    }
                    if (fds[0].revents
                        & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL))
                        != 0
                    {
                        let slice = remaining.max(Duration::from_millis(1));
                        if slice != read_slice {
                            sock.stream.set_read_timeout(Some(slice)).map_err(|e| {
                                entry_error(
                                    "managed_transport_unavailable",
                                    "Failed to set wake read timeout.",
                                )
                                .caused_by(e)
                            })?;
                            read_slice = slice;
                        }
                        if let Err(error) = sock.read_more() {
                            if !matches!(
                                error.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) {
                                return Ok(WakeWaitOutcome::Disconnected);
                            }
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = signal;
                    let slice = Duration::from_millis(wake.read_slice_ms)
                        .min(remaining.max(Duration::from_millis(1)));
                    if slice != read_slice {
                        sock.stream.set_read_timeout(Some(slice)).map_err(|e| {
                            entry_error(
                                "managed_transport_unavailable",
                                "Failed to set wake read timeout.",
                            )
                            .caused_by(e)
                        })?;
                        read_slice = slice;
                    }
                    if let Err(error) = sock.read_more() {
                        if !matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) {
                            return Ok(WakeWaitOutcome::Disconnected);
                        }
                    }
                }
            }
            Err(_) => {
                return Ok(WakeWaitOutcome::Disconnected);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn test_cfg(origin: String) -> WakeConfig {
        WakeConfig {
            origin,
            device_credential: Some("mdev_test_credential".to_string()),
            tls_config: build_tls_config(None).unwrap(),
            allow_loopback_http: true,
        }
    }

    fn read_http_upgrade_key(stream: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).unwrap();
            buf.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&buf);
        for line in head.split("\r\n") {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                    return v.trim().to_string();
                }
            }
        }
        panic!("missing Sec-WebSocket-Key");
    }

    fn write_unmasked_frame(stream: &mut TcpStream, opcode: u8, payload: &[u8]) {
        let mut frame = vec![0x80 | opcode, payload.len() as u8];
        frame.extend_from_slice(payload);
        stream.write_all(&frame).unwrap();
        stream.flush().unwrap();
    }

    #[test]
    fn busy_socket_neither_delays_ping_nor_acknowledges_it_with_unrelated_frames() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let accept = expected_accept(&read_http_upgrade_key(&mut stream));
            write!(stream, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").unwrap();
            stream
                .set_read_timeout(Some(Duration::from_millis(5)))
                .unwrap();
            let start = Instant::now();
            let mut input = Vec::new();
            while start.elapsed() < Duration::from_secs(2) {
                if stream.write_all(b"\x81\x02{}\x8a\x01x").is_err() {
                    break;
                }
                let mut buf = [0; 64];
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => input.extend_from_slice(&buf[..n]),
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => break,
                }
            }
            assert!(
                start.elapsed() < Duration::from_secs(2),
                "unrelated traffic postponed the deadline"
            );
            assert_eq!(input.len(), 10, "one unanswered text ping");
            assert_eq!(&input[..2], &[0x81, 0x84]);
        });
        let outcome = wait_for_wake_blocking(
            &test_cfg(format!("http://{addr}")),
            &AtomicBool::new(false),
            || WakeSettings {
                ping_interval_ms: 60,
                pong_timeout_ms: 60,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(outcome, WakeWaitOutcome::Disconnected);
        handle.join().unwrap();
    }

    #[test]
    fn parked_socket_uses_reloaded_ping_and_pending_pong_timers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (updates, settings) = tokio::sync::watch::channel(WakeSettings::default());
        let signal = Arc::new(WakeSignal::new().unwrap());
        let signal_for_server = Arc::clone(&signal);
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let key = read_http_upgrade_key(&mut stream);
            let accept = expected_accept(&key);
            write!(stream, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").unwrap();
            updates.send_modify(|wake| {
                wake.read_slice_ms = 10;
                wake.ping_interval_ms = 40;
            });
            signal_for_server.wake();
            let mut frame = [0; 10];
            stream.read_exact(&mut frame).unwrap();
            assert_eq!(&frame[..2], &[0x81, 0x84]);
            for (index, byte) in b"ping".iter().enumerate() {
                assert_eq!(frame[6 + index] ^ frame[2 + index], *byte);
            }
            write_unmasked_frame(&mut stream, 0x1, b"pong");
            stream.read_exact(&mut frame).unwrap();
            assert_eq!(&frame[..2], &[0x81, 0x84]);
            updates.send_modify(|wake| wake.pong_timeout_ms = 30);
            signal_for_server.wake();
            assert_eq!(stream.read(&mut frame).unwrap(), 0);
        });
        let outcome = wait_for_wake_with_signal(
            &test_cfg(format!("http://{addr}")),
            &AtomicBool::new(false),
            Some(&signal),
            || *settings.borrow(),
        )
        .unwrap();
        assert_eq!(outcome, WakeWaitOutcome::Disconnected);
        handle.join().unwrap();
    }

    #[test]
    fn idle_wake_signal_interrupts_full_ping_wait_without_spin_polling() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let signal = Arc::new(WakeSignal::new().unwrap());
        let stop_for_server = Arc::clone(&stop);
        let signal_for_server = Arc::clone(&signal);
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let key = read_http_upgrade_key(&mut stream);
            let accept = expected_accept(&key);
            write!(stream, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").unwrap();
            thread::sleep(Duration::from_millis(40));
            stop_for_server.store(true, Ordering::SeqCst);
            signal_for_server.wake();
            // Client should send masked Close(1000) promptly despite 45s ping/read_slice.
            let mut close_frame = [0u8; 8];
            stream.read_exact(&mut close_frame).unwrap();
            assert_eq!(close_frame[0], 0x88);
        });
        // Loading platform root certificates is unrelated to the self-pipe wake latency.
        let config = test_cfg(format!("http://{addr}"));
        let started = Instant::now();
        let outcome =
            wait_for_wake_with_signal(&config, &stop, Some(&signal), WakeSettings::default)
                .unwrap();
        assert_eq!(outcome, WakeWaitOutcome::Stopped);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "expected prompt self-pipe wakeup, took {:?}",
            started.elapsed()
        );
        handle.join().unwrap();
    }

    #[test]
    fn websocket_wake_handles_pong_and_wakes_on_push() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let key = read_http_upgrade_key(&mut stream);
            let accept = expected_accept(&key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            stream.write_all(resp.as_bytes()).unwrap();
            stream.flush().unwrap();
            write_unmasked_frame(&mut stream, 0x1, b"pong");
            thread::sleep(Duration::from_millis(40));
            write_unmasked_frame(&mut stream, 0x1, br#"{"wake":1}"#);
        });

        let stop = AtomicBool::new(false);
        let out = wait_for_wake_blocking(
            &test_cfg(format!("http://{addr}")),
            &stop,
            WakeSettings::default,
        )
        .unwrap();
        assert_eq!(out, WakeWaitOutcome::Woken);
        handle.join().unwrap();
    }

    #[test]
    fn websocket_wake_reads_coalesced_frame_in_upgrade_packet() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let key = read_http_upgrade_key(&mut stream);
            let accept = expected_accept(&key);
            let mut packet = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            .into_bytes();
            let payload = br#"{"wake":1}"#;
            packet.push(0x81);
            packet.push(payload.len() as u8);
            packet.extend_from_slice(payload);
            stream.write_all(&packet).unwrap();
            stream.flush().unwrap();
        });

        let stop = AtomicBool::new(false);
        let out = wait_for_wake_blocking(
            &test_cfg(format!("http://{addr}")),
            &stop,
            WakeSettings::default,
        )
        .unwrap();
        assert_eq!(out, WakeWaitOutcome::Woken);
        handle.join().unwrap();
    }

    #[test]
    fn websocket_wake_maps_4003_close_to_revocation_and_404_to_unsupported() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let key = read_http_upgrade_key(&mut stream);
            let accept = expected_accept(&key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            stream.write_all(resp.as_bytes()).unwrap();
            let mut close_payload = 4003u16.to_be_bytes().to_vec();
            close_payload.extend_from_slice(b"managed_endpoint_revoked");
            write_unmasked_frame(&mut stream, 0x8, &close_payload);

            let (mut stream2, _) = listener.accept().unwrap();
            let _ = read_http_upgrade_key(&mut stream2);
            stream2
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\n{}")
                .unwrap();
        });

        let stop = AtomicBool::new(false);
        let err = wait_for_wake_blocking(
            &test_cfg(format!("http://{addr}")),
            &stop,
            WakeSettings::default,
        )
        .unwrap_err();
        assert_eq!(err.code(), "managed_endpoint_revoked");

        let out = wait_for_wake_blocking(
            &test_cfg(format!("http://{addr}")),
            &stop,
            WakeSettings::default,
        )
        .unwrap();
        assert_eq!(out, WakeWaitOutcome::Unsupported);
        handle.join().unwrap();
    }

    fn read_socks5_domain_connect(stream: &mut TcpStream, expected_host: &str, expected_port: u16) {
        let mut head = [0u8; 4];
        stream.read_exact(&mut head).unwrap();
        assert_eq!(&head[..3], &[0x05, 0x01, 0x00]);
        assert_eq!(head[3], 0x03);
        let mut len = [0u8; 1];
        stream.read_exact(&mut len).unwrap();
        let mut domain = vec![0u8; len[0] as usize];
        stream.read_exact(&mut domain).unwrap();
        assert_eq!(domain, expected_host.as_bytes());
        let mut port = [0u8; 2];
        stream.read_exact(&mut port).unwrap();
        assert_eq!(u16::from_be_bytes(port), expected_port);
    }

    fn write_socks5_success(stream: &mut TcpStream) {
        stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .unwrap();
        stream.flush().unwrap();
    }

    #[test]
    fn socks5_no_auth_domain_connect_tunnels_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            stream.write_all(&[0x05, 0x00]).unwrap();
            stream.flush().unwrap();
            read_socks5_domain_connect(&mut stream, "example.test", 443);
            write_socks5_success(&mut stream);
            let mut payload = [0u8; 4];
            stream.read_exact(&mut payload).unwrap();
            assert_eq!(&payload, b"ping");
            stream.write_all(&payload).unwrap();
            stream.flush().unwrap();
        });

        let proxy = Url::parse(&format!("socks5://{addr}")).unwrap();
        let mut stream =
            connect_via_socks5_proxy(&proxy, "example.test", 443, WakeSettings::default()).unwrap();
        stream.write_all(b"ping").unwrap();
        stream.flush().unwrap();
        let mut echoed = [0u8; 4];
        stream.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"ping");
        handle.join().unwrap();
    }

    #[test]
    fn socks5_username_password_auth_connect_tunnels_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut greeting = [0u8; 4];
            stream.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [0x05, 0x02, 0x00, 0x02]);
            stream.write_all(&[0x05, 0x02]).unwrap();
            stream.flush().unwrap();
            let mut auth = [0u8; 11];
            stream.read_exact(&mut auth).unwrap();
            assert_eq!(auth, *b"\x01\x04user\x04pass");
            stream.write_all(&[0x01, 0x00]).unwrap();
            stream.flush().unwrap();
            read_socks5_domain_connect(&mut stream, "example.test", 8443);
            write_socks5_success(&mut stream);
            let mut payload = [0u8; 4];
            stream.read_exact(&mut payload).unwrap();
            assert_eq!(&payload, b"pong");
            stream.write_all(&payload).unwrap();
            stream.flush().unwrap();
        });

        let proxy = Url::parse(&format!("socks5://user:pass@{addr}")).unwrap();
        let mut stream =
            connect_via_socks5_proxy(&proxy, "example.test", 8443, WakeSettings::default())
                .unwrap();
        stream.write_all(b"pong").unwrap();
        stream.flush().unwrap();
        let mut echoed = [0u8; 4];
        stream.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"pong");
        handle.join().unwrap();
    }

    #[test]
    fn socks5_error_reply_is_rejected_cleanly() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            stream.write_all(&[0x05, 0x00]).unwrap();
            stream.flush().unwrap();
            read_socks5_domain_connect(&mut stream, "example.test", 443);
            stream
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .unwrap();
            stream.flush().unwrap();
        });

        let proxy = Url::parse(&format!("socks5h://{addr}")).unwrap();
        let err = connect_via_socks5_proxy(&proxy, "example.test", 443, WakeSettings::default())
            .unwrap_err();
        assert!(err.to_string().contains("reply code 0x05"), "{err}");
        handle.join().unwrap();
    }
}
