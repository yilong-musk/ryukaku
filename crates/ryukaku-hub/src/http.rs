use std::sync::Arc;
use std::time::Duration;

use ryukaku_crypto::{Ed25519Identity, constant_time_eq};
use ryukaku_proto::{ApprovalUnlock, SignedSessionGrant, b64url_decode};
use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

use crate::mcp::handle_mcp_jsonrpc_with_session;
use crate::{ActiveMcpSession, HubState};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const READ_TIMEOUT_SECS: u64 = 15;
const TOTAL_REQ_DEADLINE_SECS: u64 = 25;
const TLS_HANDSHAKE_TIMEOUT_SECS: u64 = 10;
const MAX_HTTP_CONNECTIONS: usize = 512;

/// Minimal, zero-dependency, DoS-bounded HTTP/1.1 server for MCP (`/mcp`) and Approval/Session API.
/// Supports native strict TLS 1.3 when `tls_acceptor` is `Some(_)`.
pub async fn serve_http_listener(
    listener: TcpListener,
    tls_acceptor: Option<TlsAcceptor>,
    state: Arc<HubState>,
) {
    let conn_sem = Arc::new(Semaphore::new(MAX_HTTP_CONNECTIONS));
    loop {
        let Ok((stream, _peer)) = listener.accept().await else {
            continue;
        };
        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
            continue;
        };
        let st = Arc::clone(&state);
        let acceptor = tls_acceptor.clone();
        tokio::spawn(async move {
            let _permit = permit;
            match acceptor {
                Some(tls) => {
                    if let Ok(Ok(mut tls_stream)) = tokio::time::timeout(
                        Duration::from_secs(TLS_HANDSHAKE_TIMEOUT_SECS),
                        tls.accept(stream),
                    )
                    .await
                    {
                        let _ = handle_connection(&mut tls_stream, st).await;
                        let _ = tls_stream.shutdown().await;
                    }
                }
                None => {
                    let mut plain = stream;
                    let _ = handle_connection(&mut plain, st).await;
                    let _ = plain.shutdown().await;
                }
            }
        });
    }
}

struct ParsedRequest {
    method: String,
    path: String,
    auth_header: Option<String>,
    session_id_header: Option<String>,
    body: Vec<u8>,
}

async fn read_http_request<S>(stream: &mut S) -> Result<ParsedRequest, (u16, &'static str)>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let read_fut = stream.read(&mut tmp);
        let n = tokio::time::timeout(Duration::from_secs(READ_TIMEOUT_SECS), read_fut)
            .await
            .map_err(|_| (408, "request timeout"))?
            .map_err(|_| (400, "read error"))?;
        if n == 0 {
            return Err((400, "unexpected EOF"));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err((431, "headers too large"));
        }
    };

    let head_str =
        std::str::from_utf8(&buf[..header_end]).map_err(|_| (400, "non-utf8 headers"))?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().ok_or((400, "missing request line"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or((400, "missing method"))?.to_owned();
    let raw_target = parts.next().ok_or((400, "missing target"))?;
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_owned();

    let mut content_length: Option<usize> = None;
    let mut auth_header = None;
    let mut session_id_header = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("transfer-encoding") {
                return Err((400, "transfer-encoding is not supported"));
            } else if k.eq_ignore_ascii_case("content-length") {
                if content_length.is_some() {
                    return Err((400, "duplicate content-length header"));
                }
                content_length = Some(
                    v.trim()
                        .parse::<usize>()
                        .map_err(|_| (400, "invalid content-length"))?,
                );
            } else if k.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim().to_owned());
            } else if k.eq_ignore_ascii_case("x-ryukaku-session-id") {
                session_id_header = Some(v.trim().to_owned());
            }
        }
    }
    let content_length = content_length.unwrap_or(0);

    if content_length > MAX_BODY_BYTES {
        return Err((413, "payload too large"));
    }

    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(content_length);
    if buf.len() > body_start {
        body.extend_from_slice(&buf[body_start..]);
    }
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let mut chunk = vec![0u8; remaining.min(8192)];
        let n = tokio::time::timeout(
            Duration::from_secs(READ_TIMEOUT_SECS),
            stream.read(&mut chunk),
        )
        .await
        .map_err(|_| (408, "body read timeout"))?
        .map_err(|_| (400, "body read error"))?;
        if n == 0 {
            return Err((400, "truncated body"));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    Ok(ParsedRequest {
        method,
        path,
        auth_header,
        session_id_header,
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn write_json_response<S>(
    stream: &mut S,
    status: u16,
    reason: &str,
    body: &str,
) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Cache-Control: no-store\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.flush().await
}

fn check_bearer(auth_header: Option<&str>, expected_token: &str) -> bool {
    let Some(h) = auth_header else {
        return false;
    };
    let Some(token) = h.strip_prefix("Bearer ") else {
        return false;
    };
    constant_time_eq(token.as_bytes(), expected_token.as_bytes())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KillRequest {
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    grant_id: Option<String>,
    #[serde(default = "default_true")]
    kill_all_jobs: bool,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpsertSessionRequest {
    #[serde(default = "default_session_id")]
    session_id: String,
    #[serde(default = "default_true")]
    set_default: bool,
    grant: SignedSessionGrant,
    session_key_b64: String,
}

fn default_true() -> bool {
    true
}

fn default_session_id() -> String {
    "default".to_owned()
}

async fn handle_connection<S>(mut stream: S, state: Arc<HubState>) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = match tokio::time::timeout(
        Duration::from_secs(TOTAL_REQ_DEADLINE_SECS),
        read_http_request(&mut stream),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err((code, msg))) => {
            let body = json!({ "error": msg }).to_string();
            return write_json_response(&mut stream, code, "Bad Request", &body).await;
        }
        Err(_) => {
            let body = json!({ "error": "request deadline exceeded" }).to_string();
            return write_json_response(&mut stream, 408, "Request Timeout", &body).await;
        }
    };

    if req.method == "GET" && req.path == "/healthz" {
        let count = state.connected_manifests().len();
        let body = json!({ "ok": true, "connected_devices": count }).to_string();
        return write_json_response(&mut stream, 200, "OK", &body).await;
    }

    let is_admin = check_bearer(req.auth_header.as_deref(), &state.admin_token);
    let is_mcp_only = !is_admin
        && state
            .mcp_token
            .as_deref()
            .is_some_and(|tok| check_bearer(req.auth_header.as_deref(), tok));

    if !is_admin && !is_mcp_only {
        let body = json!({ "error": "unauthorized" }).to_string();
        return write_json_response(&mut stream, 401, "Unauthorized", &body).await;
    }

    if is_mcp_only && !(req.method == "POST" && req.path == "/mcp") {
        let body =
            json!({ "error": "forbidden: mcp.token is restricted to POST /mcp" }).to_string();
        return write_json_response(&mut stream, 403, "Forbidden", &body).await;
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/mcp") => {
            let resp = handle_mcp_jsonrpc_with_session(
                &state,
                req.session_id_header.as_deref(),
                &req.body,
            )
            .await;
            let body = resp.to_string();
            write_json_response(&mut stream, 200, "OK", &body).await
        }

        ("GET", "/api/v1/devices") => {
            let devices = state.connected_manifests();
            let body = serde_json::to_string(&devices).unwrap_or_else(|_| "[]".to_owned());
            write_json_response(&mut stream, 200, "OK", &body).await
        }

        ("GET", "/api/v1/sessions") => {
            let sessions = state.list_sessions();
            let body = serde_json::to_string(&sessions).unwrap_or_else(|_| "[]".to_owned());
            write_json_response(&mut stream, 200, "OK", &body).await
        }

        ("POST", "/api/v1/sessions") => {
            let parsed: UpsertSessionRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    let body =
                        json!({ "error": format!("invalid session payload: {e}") }).to_string();
                    return write_json_response(&mut stream, 400, "Bad Request", &body).await;
                }
            };
            let key_bytes = match b64url_decode(&parsed.session_key_b64) {
                Ok(b) => b,
                Err(e) => {
                    let body =
                        json!({ "error": format!("invalid session_key_b64: {e}") }).to_string();
                    return write_json_response(&mut stream, 400, "Bad Request", &body).await;
                }
            };
            let session_identity = match Ed25519Identity::from_pkcs8_bytes(key_bytes) {
                Ok(id) => id,
                Err(e) => {
                    let body = json!({ "error": format!("invalid session key: {e}") }).to_string();
                    return write_json_response(&mut stream, 400, "Bad Request", &body).await;
                }
            };
            match state.upsert_session(
                parsed.session_id,
                ActiveMcpSession {
                    grant: parsed.grant,
                    session_identity,
                },
                parsed.set_default,
            ) {
                Ok(info) => {
                    let body = serde_json::to_string(&info).unwrap_or_else(|_| "{}".to_owned());
                    write_json_response(&mut stream, 200, "OK", &body).await
                }
                Err(e) => {
                    let body = json!({ "error": e }).to_string();
                    write_json_response(&mut stream, 400, "Bad Request", &body).await
                }
            }
        }

        ("DELETE", p) if p.starts_with("/api/v1/sessions/") => {
            let id = p.trim_start_matches("/api/v1/sessions/");
            if state.remove_session(id) {
                let body = json!({ "ok": true, "removed": id }).to_string();
                write_json_response(&mut stream, 200, "OK", &body).await
            } else {
                let body = json!({ "error": "session not found" }).to_string();
                write_json_response(&mut stream, 404, "Not Found", &body).await
            }
        }

        ("GET", "/api/v1/approvals") => {
            let notices = state.list_pending_approvals();
            let body = serde_json::to_string(&notices).unwrap_or_else(|_| "[]".to_owned());
            write_json_response(&mut stream, 200, "OK", &body).await
        }

        ("GET", p) if p.starts_with("/api/v1/approvals/") => {
            let id = p.trim_start_matches("/api/v1/approvals/");
            match state.get_approval_status(id) {
                Some(res) => {
                    let body = serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_owned());
                    write_json_response(&mut stream, 200, "OK", &body).await
                }
                None => {
                    let body = json!({ "error": "approval not found" }).to_string();
                    write_json_response(&mut stream, 404, "Not Found", &body).await
                }
            }
        }

        ("POST", "/api/v1/kill") => {
            let parsed: KillRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    let body = json!({ "error": format!("invalid kill payload: {e}") }).to_string();
                    return write_json_response(&mut stream, 400, "Bad Request", &body).await;
                }
            };
            let reason = if parsed.reason.trim().is_empty() {
                "kill switch triggered".to_owned()
            } else {
                parsed.reason
            };
            match state
                .trigger_kill_switch(
                    parsed.device_id.as_deref(),
                    parsed.grant_id,
                    parsed.kill_all_jobs,
                    reason,
                )
                .await
            {
                Ok(notified) => {
                    let body = json!({ "ok": true, "notified_devices": notified }).to_string();
                    write_json_response(&mut stream, 200, "OK", &body).await
                }
                Err(e) => {
                    let body = json!({ "error": e }).to_string();
                    write_json_response(&mut stream, 500, "Internal Server Error", &body).await
                }
            }
        }

        ("POST", p) if p.starts_with("/api/v1/approvals/") && p.ends_with("/sign") => {
            let unlock: ApprovalUnlock = match serde_json::from_slice(&req.body) {
                Ok(u) => u,
                Err(e) => {
                    let body =
                        json!({ "error": format!("invalid approval unlock: {e}") }).to_string();
                    return write_json_response(&mut stream, 400, "Bad Request", &body).await;
                }
            };
            match state.submit_approval(unlock).await {
                Ok(outcome) => {
                    let body = serde_json::to_string(&outcome).unwrap_or_else(|_| "{}".to_owned());
                    write_json_response(&mut stream, 200, "OK", &body).await
                }
                Err(e) => {
                    let body = json!({ "error": e }).to_string();
                    write_json_response(&mut stream, 400, "Bad Request", &body).await
                }
            }
        }

        ("POST", p) if p.starts_with("/api/v1/approvals/") && p.ends_with("/reject") => {
            let id = p
                .trim_start_matches("/api/v1/approvals/")
                .trim_end_matches("/reject");
            match state.reject_approval(id) {
                Ok(()) => {
                    let body = json!({ "ok": true, "rejected": id }).to_string();
                    write_json_response(&mut stream, 200, "OK", &body).await
                }
                Err(e) => {
                    let body = json!({ "error": e }).to_string();
                    write_json_response(&mut stream, 404, "Not Found", &body).await
                }
            }
        }

        _ => {
            let body = json!({ "error": "not found" }).to_string();
            write_json_response(&mut stream, 404, "Not Found", &body).await
        }
    }
}
