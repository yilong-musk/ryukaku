//! Pure-`libc` Linux Landlock LSM filesystem confinement (zero external crates).
//!
//! Builds the kernel ruleset FD in the parent process and applies ONLY async-signal-safe
//! `prctl(PR_SET_NO_NEW_PRIVS)` + `landlock_restrict_self(fd)` inside `pre_exec`.

use std::path::PathBuf;

use ryukaku_policy::LandlockMode;
use ryukaku_proto::AccessTier;

use crate::SandboxError;

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use super::*;

    // Architecture-independent Linux UAPI syscall numbers for Landlock (>= 5.13).
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

    // Landlock ABI v1 filesystem access bits
    const ACCESS_FS_EXECUTE: u64 = 1 << 0;
    const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
    const ACCESS_FS_READ_FILE: u64 = 1 << 2;
    const ACCESS_FS_READ_DIR: u64 = 1 << 3;
    const ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
    const ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
    const ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
    const ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
    const ACCESS_FS_MAKE_REG: u64 = 1 << 8;
    const ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
    const ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
    const ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
    const ACCESS_FS_MAKE_SYM: u64 = 1 << 12;

    const ACCESS_FS_V1_ALL: u64 = ACCESS_FS_EXECUTE
        | ACCESS_FS_WRITE_FILE
        | ACCESS_FS_READ_FILE
        | ACCESS_FS_READ_DIR
        | ACCESS_FS_REMOVE_DIR
        | ACCESS_FS_REMOVE_FILE
        | ACCESS_FS_MAKE_CHAR
        | ACCESS_FS_MAKE_DIR
        | ACCESS_FS_MAKE_REG
        | ACCESS_FS_MAKE_SOCK
        | ACCESS_FS_MAKE_FIFO
        | ACCESS_FS_MAKE_BLOCK
        | ACCESS_FS_MAKE_SYM;

    const ACCESS_RO_DIR: u64 = ACCESS_FS_EXECUTE | ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR;
    const ACCESS_RO_FILE: u64 = ACCESS_FS_EXECUTE | ACCESS_FS_READ_FILE;
    const ACCESS_RW_DIR: u64 = ACCESS_RO_DIR
        | ACCESS_FS_WRITE_FILE
        | ACCESS_FS_REMOVE_DIR
        | ACCESS_FS_REMOVE_FILE
        | ACCESS_FS_MAKE_DIR
        | ACCESS_FS_MAKE_REG
        | ACCESS_FS_MAKE_SYM;

    const SYSTEM_RO_PATHS: &[&str] = &[
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/ssl",
        "/etc/ca-certificates",
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/nsswitch.conf",
        "/etc/passwd",
        "/etc/group",
        "/dev/null",
        "/dev/zero",
        "/dev/urandom",
        "/proc/self",
    ];

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
    }

    // Linux UAPI declares `struct landlock_path_beneath_attr` as packed (12 bytes).
    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    /// Owns an open Landlock ruleset file descriptor (`O_CLOEXEC` / closed on Drop).
    #[derive(Debug)]
    pub struct PreparedLandlock {
        ruleset_fd: i32,
    }

    impl PreparedLandlock {
        pub fn raw_fd(&self) -> i32 {
            self.ruleset_fd
        }

        /// Applies `PR_SET_NO_NEW_PRIVS` + `landlock_restrict_self` inside `pre_exec`.
        ///
        /// # Safety
        /// Only valid in a forked child (`pre_exec`) holding a `prepare_landlock` ruleset fd.
        #[allow(
            unsafe_code,
            reason = "restricting the current process to a Landlock ruleset is raw syscall only"
        )]
        pub(crate) unsafe fn apply_in_child(ruleset_fd: i32) -> std::io::Result<()> {
            // SAFETY: async-signal-safe syscalls on a live ruleset fd owned by `PreparedLandlock`.
            unsafe {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let _ = libc::close(ruleset_fd);
            }
            Ok(())
        }
    }

    impl Drop for PreparedLandlock {
        fn drop(&mut self) {
            if self.ruleset_fd >= 0 {
                #[allow(
                    unsafe_code,
                    reason = "closing an owned raw fd has no safe std equivalent"
                )]
                // SAFETY: the descriptor is owned by this struct and dropped exactly once.
                unsafe {
                    let _ = libc::close(self.ruleset_fd);
                }
            }
        }
    }

    /// Probes the running Linux kernel for Landlock LSM ABI version (returns `None` if unsupported).
    pub fn probe_landlock_abi() -> Option<u32> {
        #[allow(
            unsafe_code,
            reason = "probing the Landlock ABI requires the raw create_ruleset syscall"
        )]
        // SAFETY: `landlock_create_ruleset` with the version flag takes no pointer arguments.
        let rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<libc::c_void>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if rc > 0 { u32::try_from(rc).ok() } else { None }
    }

    pub fn prepare_landlock(
        mode: LandlockMode,
        allow_roots: &[PathBuf],
        effective_tier: AccessTier,
    ) -> Result<Option<PreparedLandlock>, SandboxError> {
        if mode == LandlockMode::Off {
            return Ok(None);
        }
        let Some(_abi) = probe_landlock_abi() else {
            return match mode {
                LandlockMode::Enforce => Err(SandboxError::PolicyViolation(
                    "Linux Landlock LSM is required by policy (`landlock = enforce`) but unsupported by this kernel"
                        .to_owned(),
                )),
                LandlockMode::BestEffort | LandlockMode::Off => Ok(None),
            };
        };

        let attr = LandlockRulesetAttr {
            handled_access_fs: ACCESS_FS_V1_ALL,
        };
        #[allow(
            unsafe_code,
            reason = "creating a Landlock ruleset requires the raw create_ruleset syscall"
        )]
        // SAFETY: `attr` is a `repr(C)` struct whose size is passed alongside it and outlives the
        // call; the returned descriptor is owned by `PreparedLandlock` right below.
        let fd = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const LandlockRulesetAttr,
                std::mem::size_of::<LandlockRulesetAttr>(),
                0u32,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            return match mode {
                LandlockMode::Enforce => Err(SandboxError::PolicyViolation(format!(
                    "landlock_create_ruleset failed: {err}"
                ))),
                LandlockMode::BestEffort | LandlockMode::Off => Ok(None),
            };
        }
        let prepared = PreparedLandlock {
            ruleset_fd: fd as i32,
        };

        // Add read-only system runtime paths so dynamic binaries can start cleanly.
        for sys_path in SYSTEM_RO_PATHS {
            let p = Path::new(sys_path);
            if p.exists() {
                let rights = if p.is_dir() {
                    ACCESS_RO_DIR
                } else {
                    ACCESS_RO_FILE
                };
                let _ = add_path_rule(prepared.ruleset_fd, p, rights);
            }
        }

        let ws_rights = if effective_tier >= AccessTier::WorkspaceWrite {
            ACCESS_RW_DIR
        } else {
            ACCESS_RO_DIR
        };
        for root in allow_roots {
            if root.exists() {
                add_path_rule(prepared.ruleset_fd, root, ws_rights).map_err(|e| {
                    SandboxError::PolicyViolation(format!(
                        "landlock_add_rule for `{}` failed: {e}",
                        root.display()
                    ))
                })?;
            }
        }

        Ok(Some(prepared))
    }

    fn add_path_rule(ruleset_fd: i32, path: &Path, allowed_access: u64) -> std::io::Result<()> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
        #[allow(
            unsafe_code,
            reason = "O_PATH descriptors for ruleset anchoring are only reachable via libc::open"
        )]
        // SAFETY: `c_path` is a NUL-terminated string that outlives the call.
        let parent_fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if parent_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let rule = LandlockPathBeneathAttr {
            allowed_access,
            parent_fd,
        };
        #[allow(
            unsafe_code,
            reason = "attaching a path-beneath rule requires the raw add_rule syscall"
        )]
        // SAFETY: `rule` is a packed `repr(C)` struct matching the kernel UAPI layout, and it
        // outlives the call; `parent_fd` is an open O_PATH descriptor.
        let rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &rule as *const LandlockPathBeneathAttr,
                0u32,
            )
        };
        #[allow(
            unsafe_code,
            reason = "closing the temporary O_PATH descriptor has no safe std equivalent"
        )]
        // SAFETY: `parent_fd` was opened above and is not used afterwards.
        unsafe {
            let _ = libc::close(parent_fd);
        }
        if rc != 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod fallback_impl {
    use super::*;

    #[derive(Debug)]
    pub struct PreparedLandlock;

    impl PreparedLandlock {
        pub fn raw_fd(&self) -> i32 {
            -1
        }
    }

    pub fn probe_landlock_abi() -> Option<u32> {
        None
    }

    pub fn prepare_landlock(
        mode: LandlockMode,
        _allow_roots: &[PathBuf],
        _effective_tier: AccessTier,
    ) -> Result<Option<PreparedLandlock>, SandboxError> {
        if mode == LandlockMode::Enforce {
            return Err(SandboxError::PolicyViolation(
                "Landlock LSM enforcement is only supported on Linux >= 5.13".to_owned(),
            ));
        }
        Ok(None)
    }
}

#[cfg(target_os = "linux")]
pub use linux_impl::{PreparedLandlock, prepare_landlock, probe_landlock_abi};

#[cfg(not(target_os = "linux"))]
pub use fallback_impl::{PreparedLandlock, prepare_landlock, probe_landlock_abi};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn landlock_off_always_succeeds_and_enforce_fails_closed_when_unsupported() {
        let off = prepare_landlock(LandlockMode::Off, &[], AccessTier::ReadOnly);
        assert!(off.is_ok());

        if probe_landlock_abi().is_none() {
            let enforced = prepare_landlock(LandlockMode::Enforce, &[], AccessTier::ReadOnly);
            assert!(matches!(enforced, Err(SandboxError::PolicyViolation(_))));
            let best = prepare_landlock(LandlockMode::BestEffort, &[], AccessTier::ReadOnly);
            assert!(matches!(best, Ok(None)));
        }
    }
}
