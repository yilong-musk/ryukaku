use std::time::{SystemTime, UNIX_EPOCH};

use ryukaku_proto::HostResources;

/// Zero-dependency cross-platform host resource sampler (Linux `/proc`, macOS `sysctl`, fallback).
pub fn collect_host_resources() -> HostResources {
    let cpu_count = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    let sampled_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let (load_avg_1m, mem_total_bytes, mem_available_bytes) = read_platform_stats();

    HostResources {
        cpu_count,
        load_avg_1m,
        mem_total_bytes,
        mem_available_bytes,
        gpu_summary: None,
        sampled_at,
    }
}

/// Cross-platform hostname helper without external crates.
pub fn host_name() -> String {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        #[allow(
            unsafe_code,
            reason = "gethostname has no safe libc wrapper and needs a raw writable buffer"
        )]
        // SAFETY: `buf` is a writable array whose length is passed to the kernel; the result is
        // only read back as bytes after a successful call.
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast::<libc::c_char>(), buf.len()) };
        if rc == 0 {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            if let Ok(s) = std::str::from_utf8(&buf[..end])
                && !s.trim().is_empty()
            {
                return s.trim().to_owned();
            }
        }
    }
    #[cfg(windows)]
    if let Ok(name) = std::env::var("COMPUTERNAME")
        && !name.trim().is_empty()
    {
        return name;
    }
    std::env::var("HOSTNAME").unwrap_or_else(|_| "unknown-host".to_owned())
}

#[cfg(target_os = "linux")]
fn read_platform_stats() -> (f64, u64, u64) {
    let load = std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .unwrap_or(0.0);

    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
        for line in meminfo.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                total_kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                avail_kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
            }
        }
    }
    (load, total_kb * 1024, avail_kb * 1024)
}

#[cfg(target_os = "macos")]
fn read_platform_stats() -> (f64, u64, u64) {
    let mut loads = [0.0f64; 3];
    #[allow(
        unsafe_code,
        reason = "getloadavg writes through a raw pointer and has no safe wrapper"
    )]
    // SAFETY: `loads` has room for exactly the three elements requested.
    let n = unsafe { libc::getloadavg(loads.as_mut_ptr(), 3) };
    let load = if n >= 1 { loads[0] } else { 0.0 };

    let mut mem_total: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    let mut mib = [libc::CTL_HW, libc::HW_MEMSIZE];
    #[allow(
        unsafe_code,
        reason = "sysctl reads kernel memory info through raw pointers"
    )]
    // SAFETY: `mib` is the valid MIB for `HW_MEMSIZE`, `mem_total`/`len` are sized for a `u64`.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            2,
            (&mut mem_total as *mut u64).cast::<libc::c_void>(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        mem_total = 0;
    }
    (load, mem_total, mem_total / 2)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn read_platform_stats() -> (f64, u64, u64) {
    (0.0, 0, 0)
}
