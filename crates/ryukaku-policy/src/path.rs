use std::path::{Component, Path, PathBuf};

use crate::{DenyReason, FsPolicy, PolicyError};

/// Lexically normalizes an absolute path without touching the filesystem.
/// Rejects NUL bytes, relative paths, and empty paths.
/// Note: Real symlink canonicalization and `O_NOFOLLOW` verification are additionally enforced in `ryukaku-sandbox`.
pub fn normalize_lexical_path(raw: &str) -> Result<PathBuf, PolicyError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(PolicyError::InvalidPath(
            "path must be non-empty and contain no NUL bytes".to_owned(),
        ));
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        return Err(PolicyError::InvalidPath(format!(
            "path `{raw}` must be absolute"
        )));
    }
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => normalized.push(p.as_os_str()),
            Component::RootDir => normalized.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return Err(PolicyError::InvalidPath(format!(
                        "path `{raw}` traverses above root"
                    )));
                }
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    Ok(normalized)
}

/// Checks `normalized` against `FsPolicy`:
/// 1. `hard_deny_paths` ALWAYS wins (L0 invariant).
/// 2. Path must lie inside at least one `allow_roots` directory.
pub fn check_path_access(fs: &FsPolicy, normalized: &Path) -> Result<(), DenyReason> {
    let path_str = normalized.to_string_lossy();
    for pattern in &fs.hard_deny_paths {
        if glob_match(pattern, &path_str) {
            return Err(DenyReason::HardDeniedPath {
                path: path_str.into_owned(),
                rule: pattern.clone(),
            });
        }
    }
    let allowed = fs.allow_roots.iter().any(|root| {
        if let Ok(norm_root) = normalize_lexical_path(root) {
            normalized == norm_root || normalized.starts_with(&norm_root)
        } else {
            false
        }
    });
    if !allowed {
        return Err(DenyReason::OutsideAllowedRoots {
            path: path_str.into_owned(),
        });
    }
    Ok(())
}

/// Zero-dependency, non-backtracking (polynomial time, zero ReDoS) glob matcher
/// supporting `?`, `*` (single segment), and `**` (cross-segment).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        return glob_match_slice(pattern.as_bytes(), text.as_bytes(), b'/', b'*', b'?');
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_slice(&p, &t, '/', '*', '?')
}

fn glob_match_slice<T: Copy + PartialEq>(p: &[T], t: &[T], slash: T, star: T, qmark: T) -> bool {
    let m = p.len();
    let n = t.len();

    // dp[i][j] = pattern[..i] matches text[..j]
    let mut prev = vec![false; n + 1];
    let mut curr = vec![false; n + 1];
    let mut scratch = vec![false; n + 1];
    prev[0] = true;

    let mut i = 0;
    while i < m {
        curr.fill(false);
        let is_double_star = p[i] == star && i + 1 < m && p[i + 1] == star;
        if is_double_star {
            let has_slash = i + 2 < m && p[i + 2] == slash;
            curr[0] = prev[0];
            for j in 1..=n {
                curr[j] = prev[j] || curr[j - 1];
            }
            if has_slash {
                scratch.fill(false);
                for j in 0..=n {
                    if prev[j] || (j > 0 && t[j - 1] == slash && curr[j - 1]) {
                        scratch[j] = true;
                    }
                }
                std::mem::swap(&mut prev, &mut scratch);
                i += 3;
            } else {
                std::mem::swap(&mut prev, &mut curr);
                i += 2;
            }
        } else if p[i] == star {
            curr[0] = prev[0];
            for j in 1..=n {
                curr[j] = prev[j] || (t[j - 1] != slash && curr[j - 1]);
            }
            std::mem::swap(&mut prev, &mut curr);
            i += 1;
        } else if p[i] == qmark {
            for j in 1..=n {
                if t[j - 1] != slash {
                    curr[j] = prev[j - 1];
                }
            }
            std::mem::swap(&mut prev, &mut curr);
            i += 1;
        } else {
            let ch = p[i];
            for j in 1..=n {
                if t[j - 1] == ch {
                    curr[j] = prev[j - 1];
                }
            }
            std::mem::swap(&mut prev, &mut curr);
            i += 1;
        }
    }
    prev[n]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexical_normalization_blocks_traversal_and_nul() {
        let p = normalize_lexical_path("/home/user/projects/../.ssh/id_ed25519");
        assert_eq!(
            p.ok().as_deref(),
            Some(Path::new("/home/user/.ssh/id_ed25519"))
        );
        assert!(normalize_lexical_path("relative/path").is_err());
        assert!(normalize_lexical_path("/tmp/foo\0bar").is_err());
    }

    #[test]
    fn glob_matches_hard_deny_patterns() {
        assert!(glob_match("**/.ssh/**", "/home/alice/.ssh/id_ed25519"));
        assert!(glob_match("**/.env", "/home/alice/projects/app/.env"));
        assert!(glob_match(
            "**/.env.*",
            "/home/alice/projects/app/.env.local"
        ));
        assert!(!glob_match("**/.env", "/home/alice/projects/app/env.rs"));
        assert!(glob_match("**/id_rsa*", "/home/alice/.ssh/id_rsa.pub"));
        assert!(glob_match("/etc/ryukaku/**", "/etc/ryukaku/policy.json"));
    }

    #[test]
    fn hard_deny_overrides_allow_roots() {
        let fs = FsPolicy {
            allow_roots: vec!["/home/alice".to_owned()],
            hard_deny_paths: vec!["**/.ssh/**".to_owned(), "**/.env".to_owned()],
            max_read_bytes: 1024,
            max_write_bytes: 1024,
            max_transfer_bytes: 4096,
        };
        let ok = normalize_lexical_path("/home/alice/projects/main.rs").ok();
        let ssh = normalize_lexical_path("/home/alice/.ssh/id_ed25519").ok();
        let env = normalize_lexical_path("/home/alice/projects/app/.env").ok();
        let outside = normalize_lexical_path("/etc/passwd").ok();
        assert!(ok.is_some() && ssh.is_some() && env.is_some() && outside.is_some());
        if let (Some(ok), Some(ssh), Some(env), Some(outside)) = (ok, ssh, env, outside) {
            assert!(check_path_access(&fs, &ok).is_ok());
            assert!(matches!(
                check_path_access(&fs, &ssh),
                Err(DenyReason::HardDeniedPath { .. })
            ));
            assert!(matches!(
                check_path_access(&fs, &env),
                Err(DenyReason::HardDeniedPath { .. })
            ));
            assert!(matches!(
                check_path_access(&fs, &outside),
                Err(DenyReason::OutsideAllowedRoots { .. })
            ));
        }
    }
}
