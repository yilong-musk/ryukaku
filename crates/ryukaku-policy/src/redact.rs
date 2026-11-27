use crate::RedactionPolicy;

const KNOWN_PREFIXES: &[(&str, usize, &str)] = &[
    ("sk-ant-", 20, "[REDACTED:anthropic_key]"),
    ("sk-proj-", 20, "[REDACTED:openai_key]"),
    ("sk-", 20, "[REDACTED:api_key]"),
    ("ghp_", 20, "[REDACTED:github_pat]"),
    ("gho_", 20, "[REDACTED:github_oauth]"),
    ("ghu_", 20, "[REDACTED:github_user_token]"),
    ("ghs_", 20, "[REDACTED:github_server_token]"),
    ("github_pat_", 24, "[REDACTED:github_pat]"),
    ("glpat-", 16, "[REDACTED:gitlab_pat]"),
    ("AKIA", 16, "[REDACTED:aws_access_key]"),
    ("ASIA", 16, "[REDACTED:aws_temp_key]"),
    ("AIza", 24, "[REDACTED:google_api_key]"),
    ("xoxb-", 20, "[REDACTED:slack_token]"),
    ("xoxp-", 20, "[REDACTED:slack_token]"),
    ("npm_", 20, "[REDACTED:npm_token]"),
];

const SENSITIVE_ENV_SUFFIXES: &[&str] = &[
    "_KEY",
    "_SECRET",
    "_TOKEN",
    "_PASSWORD",
    "_PASSWD",
    "PASSWORD",
    "PASSWD",
    "SECRET",
    "PRIVATE_KEY",
    "ACCESS_KEY",
    "AUTH_TOKEN",
    "API_KEY",
    "CLIENT_SECRET",
];

/// Zero-dependency linear-time secret redactor run on the device BEFORE output leaves the host.
/// Returns `(redacted_text, did_redact)`.
pub fn redact_secrets(policy: &RedactionPolicy, input: &str) -> (String, bool) {
    if !policy.enabled || input.is_empty() {
        return (input.to_owned(), false);
    }
    let mut current: Option<String> = None;
    let mut changed = false;

    if policy.redact_private_keys {
        let src = current.as_deref().unwrap_or(input);
        let (next, c) = redact_pem_blocks(src);
        if c {
            current = Some(next);
            changed = true;
        }
    }
    if policy.redact_env_assignments {
        let src = current.as_deref().unwrap_or(input);
        let (next, c) = redact_env_and_bearer(src);
        if c {
            current = Some(next);
            changed = true;
        }
    }
    if policy.redact_known_tokens {
        let src = current.as_deref().unwrap_or(input);
        let (next, c) = redact_prefixed_and_jwt(src);
        if c {
            current = Some(next);
            changed = true;
        }
    }

    match current {
        Some(redacted) => (redacted, changed),
        None => (input.to_owned(), false),
    }
}

fn redact_pem_blocks(input: &str) -> (String, bool) {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let mut changed = false;

    while let Some(start) = rest.find("-----BEGIN ") {
        let after_begin = &rest[start..];
        let Some(header_end_rel) = after_begin.find("-----") else {
            break;
        };
        let header_line_end = after_begin[header_end_rel + 5..]
            .find("-----")
            .map(|r| header_end_rel + 5 + r + 5);
        let Some(end_of_first_line) = header_line_end else {
            break;
        };
        let header = &after_begin[..end_of_first_line];
        if !header.contains("PRIVATE KEY") {
            out.push_str(&rest[..start + end_of_first_line]);
            rest = &rest[start + end_of_first_line..];
            continue;
        }
        out.push_str(&rest[..start]);
        changed = true;
        if let Some(end_marker) = after_begin[end_of_first_line..].find("-----END ") {
            let tail = &after_begin[end_of_first_line + end_marker..];
            let block_end = tail
                .find('\n')
                .map(|nl| end_of_first_line + end_marker + nl)
                .unwrap_or(after_begin.len());
            out.push_str("[REDACTED:private_key_block]");
            rest = &after_begin[block_end..];
        } else {
            out.push_str("[REDACTED:private_key_block]");
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    (out, changed)
}

fn redact_env_and_bearer(input: &str) -> (String, bool) {
    let mut out = String::with_capacity(input.len());
    let mut changed = false;

    for (idx, line) in input.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let (line_b, c1) = redact_all_bearers(line);
        let src1 = if c1 { line_b.as_str() } else { line };
        let (line_u, c2) = redact_url_credentials(src1);
        let src2 = if c2 { line_u.as_str() } else { src1 };
        let (line_kv, c3) = redact_sensitive_kv_in_line(src2);
        if c1 || c2 || c3 {
            changed = true;
            out.push_str(if c3 { line_kv.as_str() } else { src2 });
        } else {
            out.push_str(line);
        }
    }

    (out, changed)
}

fn redact_all_bearers(line: &str) -> (String, bool) {
    let mut rest = line;
    let mut out = String::new();
    let mut changed = false;

    while let Some((before, token_start, token_end)) = find_bearer_token(rest) {
        if !changed {
            out.reserve(line.len());
            changed = true;
        }
        out.push_str(&rest[..before]);
        out.push_str("Bearer [REDACTED:bearer_token]");
        let _ = token_start;
        rest = &rest[token_end..];
    }

    if changed {
        out.push_str(rest);
        (out, true)
    } else {
        (String::new(), false)
    }
}

fn find_bearer_token(line: &str) -> Option<(usize, usize, usize)> {
    let bytes = line.as_bytes();
    let mut search_from = 0;
    while search_from + 7 <= bytes.len() {
        let rel = bytes[search_from..]
            .windows(7)
            .position(|w| w.eq_ignore_ascii_case(b"bearer "))?;
        let pos = search_from + rel;
        let boundary_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
        let token_start = pos + 7;
        search_from = token_start;
        if !boundary_ok {
            continue;
        }
        let tail = &line[token_start..];
        if tail.starts_with("[REDACTED:") {
            continue;
        }
        let token_len = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}' | ')'))
            .unwrap_or(tail.len());
        if token_len >= 12 {
            return Some((pos, token_start, token_start + token_len));
        }
    }
    None
}

fn redact_url_credentials(line: &str) -> (String, bool) {
    let mut rest = line;
    let mut out = String::new();
    let mut changed = false;

    while let Some(scheme_sep) = rest.find("://") {
        let after_scheme = scheme_sep + 3;
        let tail = &rest[after_scheme..];
        let auth_end = tail
            .find(|c: char| {
                c == '/' || c == '?' || c == '#' || c.is_whitespace() || c == '"' || c == '\''
            })
            .unwrap_or(tail.len());
        let authority = &tail[..auth_end];
        if let Some(at_pos) = authority.rfind('@')
            && let Some(colon_pos) = authority[..at_pos].find(':')
        {
            let user = &authority[..colon_pos];
            let pass = &authority[colon_pos + 1..at_pos];
            if !user.is_empty() && !pass.is_empty() && !pass.starts_with("[REDACTED:") {
                if !changed {
                    out.reserve(line.len());
                    changed = true;
                }
                out.push_str(&rest[..after_scheme + colon_pos + 1]);
                out.push_str("[REDACTED:url_secret]");
                rest = &rest[after_scheme + at_pos..];
                continue;
            }
        }
        if changed {
            out.push_str(&rest[..after_scheme + auth_end]);
        }
        if after_scheme + auth_end >= rest.len() {
            if changed {
                rest = "";
            }
            break;
        }
        if !changed {
            // Keep scanning later URLs on the same line without allocating unless needed
            let consumed = after_scheme + auth_end;
            if rest[consumed..].contains("://") {
                out.reserve(line.len());
                out.push_str(&rest[..consumed]);
                changed = true;
                rest = &rest[consumed..];
                continue;
            } else {
                break;
            }
        }
        rest = &rest[after_scheme + auth_end..];
    }

    if changed {
        if out == line {
            (String::new(), false)
        } else {
            out.push_str(rest);
            if out == line {
                (String::new(), false)
            } else {
                (out, true)
            }
        }
    } else {
        (String::new(), false)
    }
}

/// Redacts `KEY=VALUE`, inline `FOO=1 SECRET_KEY=val`, and JSON/YAML `"api_key": "val"` / `password: val`.
fn redact_sensitive_kv_in_line(line: &str) -> (String, bool) {
    let bytes = line.as_bytes();
    let mut out = String::new();
    let mut i = 0usize;
    let mut last_copied = 0usize;
    let mut changed = false;

    while i < bytes.len() {
        // Scan an identifier `[A-Za-z0-9_-]+` (possibly quoted in JSON `"api_key"`)
        if is_key_char(bytes[i]) {
            let key_start = i;
            while i < bytes.len() && is_key_char(bytes[i]) {
                i += 1;
            }
            let key_end = i;
            let key = &line[key_start..key_end];
            if is_sensitive_env_key(key) {
                let mut sep_idx = key_end;
                let was_quoted_key = key_start > 0
                    && matches!(bytes[key_start - 1], b'"' | b'\'')
                    && sep_idx < bytes.len()
                    && bytes[sep_idx] == bytes[key_start - 1];
                if was_quoted_key {
                    sep_idx += 1;
                }
                while sep_idx < bytes.len() && matches!(bytes[sep_idx], b' ' | b'\t') {
                    sep_idx += 1;
                }
                if sep_idx < bytes.len() && matches!(bytes[sep_idx], b'=' | b':') {
                    let is_eq = bytes[sep_idx] == b'=';
                    let boundary_before_key = if was_quoted_key {
                        key_start >= 1
                    } else {
                        key_start == 0
                            || matches!(
                                bytes[key_start - 1],
                                b' ' | b'\t' | b',' | b'{' | b';' | b'(' | b'['
                            )
                    };
                    // For `:` without quoted key, require line-start YAML style (`password: secret`)
                    let valid_colon =
                        is_eq || was_quoted_key || line[..key_start].trim().is_empty();
                    if boundary_before_key && valid_colon {
                        let mut val_start = sep_idx + 1;
                        while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t') {
                            val_start += 1;
                        }
                        if val_start < bytes.len() && !line[val_start..].starts_with("[REDACTED:") {
                            if matches!(bytes[val_start], b'"' | b'\'') {
                                let quote = bytes[val_start];
                                let inner_start = val_start + 1;
                                let mut inner_end = inner_start;
                                while inner_end < bytes.len() && bytes[inner_end] != quote {
                                    if bytes[inner_end] == b'\\' && inner_end + 1 < bytes.len() {
                                        inner_end += 2;
                                    } else {
                                        inner_end += 1;
                                    }
                                }
                                if inner_end - inner_start >= 4 {
                                    if !changed {
                                        out.reserve(line.len());
                                        changed = true;
                                    }
                                    out.push_str(&line[last_copied..inner_start]);
                                    out.push_str("[REDACTED:env_secret]");
                                    last_copied = inner_end;
                                    i = (inner_end + 1).min(bytes.len());
                                    continue;
                                }
                            } else {
                                let val_len = line[val_start..]
                                    .find(|c: char| {
                                        c.is_whitespace() || matches!(c, ',' | '}' | ';' | ')')
                                    })
                                    .unwrap_or(bytes.len() - val_start);
                                if val_len >= 4 {
                                    if !changed {
                                        out.reserve(line.len());
                                        changed = true;
                                    }
                                    out.push_str(&line[last_copied..val_start]);
                                    out.push_str("[REDACTED:env_secret]");
                                    last_copied = val_start + val_len;
                                    i = last_copied;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
            continue;
        }
        if let Some(ch) = line[i..].chars().next() {
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    if changed {
        out.push_str(&line[last_copied..]);
        (out, true)
    } else {
        (String::new(), false)
    }
}

fn is_key_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn is_sensitive_env_key(key: &str) -> bool {
    if key.is_empty() || !key.bytes().all(is_key_char) {
        return false;
    }
    let normalized: String = key
        .bytes()
        .map(|b| {
            if b == b'-' {
                '_'
            } else {
                (b as char).to_ascii_uppercase()
            }
        })
        .collect();
    SENSITIVE_ENV_SUFFIXES
        .iter()
        .any(|suffix| normalized.ends_with(suffix))
}

fn redact_prefixed_and_jwt(input: &str) -> (String, bool) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut changed = false;

    while i < bytes.len() {
        let rest = &input[i..];

        // 1. Check JWT (`eyJ<b64>.eyJ<b64>.<b64>`)
        if rest.starts_with("eyJ") && is_token_boundary(bytes, i) {
            let end = scan_jwt_end(rest);
            if let Some(len) = end {
                out.push_str("[REDACTED:jwt]");
                i += len;
                changed = true;
                continue;
            }
        }

        // 2. Check known secret prefixes
        let mut matched = false;
        if is_token_boundary(bytes, i) {
            for &(prefix, min_len, label) in KNOWN_PREFIXES {
                if rest.starts_with(prefix) {
                    let tok_len = scan_token_len(rest);
                    if tok_len >= min_len {
                        out.push_str(label);
                        i += tok_len;
                        changed = true;
                        matched = true;
                        break;
                    }
                }
            }
        }
        if matched {
            continue;
        }

        // Advance one UTF-8 char
        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    (out, changed)
}

fn is_token_boundary(bytes: &[u8], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = bytes[idx - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'_')
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn scan_token_len(s: &str) -> usize {
    s.as_bytes()
        .iter()
        .take_while(|&&b| is_token_char(b))
        .count()
}

fn scan_jwt_end(s: &str) -> Option<usize> {
    let len = s
        .as_bytes()
        .iter()
        .take_while(|&&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        .count();
    let candidate = &s[..len];
    let mut parts = candidate.split('.');
    let p1 = parts.next()?;
    let p2 = parts.next()?;
    let p3 = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if p1.len() >= 10 && p2.len() >= 10 && p3.len() >= 10 {
        Some(len)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_policy() -> RedactionPolicy {
        RedactionPolicy {
            enabled: true,
            redact_private_keys: true,
            redact_known_tokens: true,
            redact_env_assignments: true,
        }
    }

    #[test]
    fn redacts_pem_api_keys_jwt_and_env() {
        let pem_begin = format!("-----BEGIN {}-----", "OPENSSH PRIVATE KEY");
        let pem_end = format!("-----END {}-----", "OPENSSH PRIVATE KEY");
        let openai_tok = format!("sk-proj-{}", "1234567890abcdefghijklmnop");
        let gh_tok = format!("ghp_{}", "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456");
        let jwt_tok = format!(
            "{}.{}.{}",
            "eyJhbGciOiJFZERTQSJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "abcdefghijklmnop123456"
        );
        let raw = format!(
            "{pem_begin}\n\
             b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n\
             {pem_end}\n\
             OPENAI_API_KEY={openai_tok}\n\
             FOO=ok DB_PASSWORD=inline_secret_pw\n\
             {{\"client_secret\":\"json_super_secret\",\"ok\":1}}\n\
             dsn: postgres://admin:db_url_pass_99@db.internal:5432/prod\n\
             token: {gh_tok}\n\
             Authorization: Bearer super_secret_token_987654, Bearer second_bearer_token_123456\n\
             jwt: {jwt_tok}\n\
             safe line: hello world\n"
        );
        let (out, redacted) = redact_secrets(&default_policy(), &raw);
        assert!(redacted);
        assert!(!out.contains("b3BlbnNzaC1rZXktdjE"));
        assert!(!out.contains(&openai_tok));
        assert!(!out.contains("inline_secret_pw"));
        assert!(!out.contains("json_super_secret"));
        assert!(!out.contains("db_url_pass_99"));
        assert!(!out.contains(&gh_tok));
        assert!(!out.contains("super_secret_token"));
        assert!(!out.contains("second_bearer_token"));
        assert!(!out.contains("eyJhbGci"));
        assert!(out.contains("safe line: hello world"));
    }
}
