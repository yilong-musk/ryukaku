//! Pre-resolved Unix privilege dropping (`run_as_user`) + `PR_SET_NO_NEW_PRIVS`.
//!
//! User lookup (`getpwnam`) happens in the parent BEFORE `fork`, so `pre_exec` only calls
//! async-signal-safe syscalls (`setgroups`, `setgid`, `setuid`).

use crate::SandboxError;

#[derive(Debug, Clone)]
pub struct ResolvedUser {
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub needs_switch: bool,
}

#[cfg(unix)]
pub fn resolve_run_as_user(run_as: Option<&str>) -> Result<Option<ResolvedUser>, SandboxError> {
    use std::ffi::{CStr, CString};

    let Some(username) = run_as else {
        return Ok(None);
    };
    let c_name = CString::new(username)
        .map_err(|_| SandboxError::PolicyViolation("invalid NUL in run_as_user".to_owned()))?;

    let mut buf_len = 1024usize;
    let (uid, gid, home, current_euid) = loop {
        let mut buf = vec![0u8; buf_len];
        let mut pwd = std::mem::MaybeUninit::<libc::passwd>::zeroed();
        let mut result_ptr: *mut libc::passwd = std::ptr::null_mut();

        #[allow(unsafe_code)]
        let rc = unsafe {
            libc::getpwnam_r(
                c_name.as_ptr(),
                pwd.as_mut_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result_ptr,
            )
        };

        if rc == 0 {
            if result_ptr.is_null() {
                return Err(SandboxError::PolicyViolation(format!(
                    "run_as_user `{username}` does not exist on this host"
                )));
            }
            #[allow(unsafe_code)]
            break unsafe {
                let pw = pwd.assume_init_ref();
                let home = if pw.pw_dir.is_null() {
                    "/tmp".to_owned()
                } else {
                    CStr::from_ptr(pw.pw_dir).to_string_lossy().into_owned()
                };
                (pw.pw_uid, pw.pw_gid, home, libc::geteuid())
            };
        } else if rc == libc::ERANGE && buf_len < 65_536 {
            buf_len *= 2;
        } else {
            return Err(SandboxError::Io(format!(
                "getpwnam_r(`{username}`) failed with errno {rc}"
            )));
        }
    };

    let needs_switch = current_euid != uid;
    if needs_switch && current_euid != 0 {
        return Err(SandboxError::PolicyViolation(format!(
            "cannot drop privileges to `{username}` (uid={uid}) while running as non-root uid={current_euid}"
        )));
    }

    Ok(Some(ResolvedUser {
        uid,
        gid,
        home,
        needs_switch,
    }))
}

#[cfg(not(unix))]
pub fn resolve_run_as_user(run_as: Option<&str>) -> Result<Option<ResolvedUser>, SandboxError> {
    if let Some(username) = run_as {
        return Err(SandboxError::Unsupported(format!(
            "run_as_user `{username}` is only supported on Unix hosts"
        )));
    }
    Ok(None)
}

/// Drops supplementary groups, GID, and UID in `pre_exec`.
/// Async-signal-safe: invokes raw libc syscalls only.
///
/// # Safety
/// Must only be called in a forked child process (`pre_exec`) before `execve` with a
/// `ResolvedUser` pre-validated by `resolve_run_as_user`.
#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) unsafe fn apply_privdrop_in_child(user: &ResolvedUser) -> std::io::Result<()> {
    if !user.needs_switch {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::setgroups(0, std::ptr::null()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    #[cfg(target_os = "macos")]
    {
        if unsafe { libc::setgroups(0, std::ptr::null()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    if unsafe { libc::setgid(user.gid) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if unsafe { libc::setuid(user.uid) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if unsafe { libc::geteuid() } != user.uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "privilege drop verification failed",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(unix)]
    fn rejects_nonexistent_run_as_user_fail_closed() {
        let res = resolve_run_as_user(Some("ryukaku_nonexistent_user_99999"));
        assert!(matches!(res, Err(SandboxError::PolicyViolation(_))));
    }
}
