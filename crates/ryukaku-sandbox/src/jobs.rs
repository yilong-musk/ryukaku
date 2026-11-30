use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ryukaku_crypto::random_hex;
use ryukaku_policy::{ApprovedExecution, RedactionPolicy, SandboxConstraints, redact_secrets};
use ryukaku_proto::{AccessTier, Action, ActionResult, DelegatedEvent};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::SandboxError;
use crate::delegation::{build_delegated_invocation, parse_delegated_ndjson};
use crate::fs::{resolve_existing_path, safe_list_dir, safe_read_file, safe_write_file_atomic};
use crate::landlock::{PreparedLandlock, prepare_landlock};
use crate::privdrop::{ResolvedUser, resolve_run_as_user};
use crate::sysinfo::collect_host_resources;
use crate::wol::send_wol_packet;

const MAX_OUTPUT_BUFFER_BYTES: usize = 512 * 1024; // 512 KiB per stream
const MAX_RETAINED_FINISHED_JOBS: usize = 256;
const FINISHED_JOB_TTL: Duration = Duration::from_secs(3600);
const PIPE_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug)]
struct JobState {
    grant_id: String,
    pid: Option<u32>,
    is_delegated: bool,
    worktree_path: Option<String>,
    running: bool,
    finished_at: Option<Instant>,
    exit_code: Option<i32>,
    raw_stdout: Vec<u8>,
    raw_stderr: Vec<u8>,
    flushed_stdout_raw_len: usize,
    flushed_stderr_raw_len: usize,
    redacted_stdout: String,
    redacted_stderr: String,
    any_redacted: bool,
    last_stderr_polled_len: usize,
    ndjson_parsed_raw_len: usize,
    cached_events: Vec<DelegatedEvent>,
    last_events_polled_idx: usize,
    final_summary: Option<String>,
    redaction: RedactionPolicy,
}

impl JobState {
    fn flush_redacted(&mut self) {
        let out_end =
            safe_flush_boundary(&self.raw_stdout, self.flushed_stdout_raw_len, self.running);
        if out_end > self.flushed_stdout_raw_len {
            let raw_chunk =
                String::from_utf8_lossy(&self.raw_stdout[self.flushed_stdout_raw_len..out_end]);
            let (clean, r) = redact_secrets(&self.redaction, &raw_chunk);
            self.redacted_stdout.push_str(&clean);
            self.any_redacted |= r;
            self.flushed_stdout_raw_len = out_end;
        }

        let err_end =
            safe_flush_boundary(&self.raw_stderr, self.flushed_stderr_raw_len, self.running);
        if err_end > self.flushed_stderr_raw_len {
            let raw_chunk =
                String::from_utf8_lossy(&self.raw_stderr[self.flushed_stderr_raw_len..err_end]);
            let (clean, r) = redact_secrets(&self.redaction, &raw_chunk);
            self.redacted_stderr.push_str(&clean);
            self.any_redacted |= r;
            self.flushed_stderr_raw_len = err_end;
        }

        if self.is_delegated && out_end > self.ndjson_parsed_raw_len {
            let raw_lines =
                String::from_utf8_lossy(&self.raw_stdout[self.ndjson_parsed_raw_len..out_end]);
            let (events, summary, r) = parse_delegated_ndjson(&raw_lines, &self.redaction);
            self.any_redacted |= r;
            if summary.is_some() {
                self.final_summary = summary;
            }
            self.cached_events.extend(events);
            self.ndjson_parsed_raw_len = out_end;
        }
    }
}

/// Computes how many bytes of `raw` can be safely redacted and exposed without splitting a
/// multi-line PEM block or a half-written streaming line while `running == true`.
fn safe_flush_boundary(raw: &[u8], already_flushed: usize, running: bool) -> usize {
    if !running {
        return raw.len();
    }
    if already_flushed >= raw.len() {
        return already_flushed;
    }
    let pending = &raw[already_flushed..];
    let pending_text = String::from_utf8_lossy(pending);
    // Hold back if an unclosed `-----BEGIN ` block is currently streaming.
    if let Some(begin_pos) = pending_text.find("-----BEGIN ")
        && pending_text[begin_pos..].find("-----END ").is_none()
    {
        // Only flush complete lines strictly before `-----BEGIN ` (if any).
        let before_begin = &pending[..begin_pos.min(pending.len())];
        if let Some(nl) = before_begin.iter().rposition(|&b| b == b'\n') {
            return already_flushed + nl + 1;
        }
        return already_flushed;
    }
    if let Some(nl) = pending.iter().rposition(|&b| b == b'\n') {
        already_flushed + nl + 1
    } else if raw.len() >= MAX_OUTPUT_BUFFER_BYTES {
        raw.len()
    } else {
        already_flushed
    }
}

fn snap_char_boundary(s: &str, idx: usize) -> usize {
    let mut pos = idx.min(s.len());
    while pos > 0 && !s.is_char_boundary(pos) {
        pos -= 1;
    }
    pos
}

/// Manages sandboxed execution, process groups, durable async jobs, and global Kill Switch.
#[derive(Debug, Clone, Default)]
pub struct JobManager {
    jobs: Arc<Mutex<HashMap<String, Arc<Mutex<JobState>>>>>,
}

struct DelegatedTaskRequest<'a> {
    grant_id: &'a str,
    workspace: &'a str,
    agent: &'a str,
    goal: &'a str,
    use_worktree: bool,
    effective_tier: AccessTier,
}

struct AsyncJobSpec<'a> {
    grant_id: &'a str,
    bin: &'a str,
    args: &'a [String],
    cwd: Option<PathBuf>,
    extra_env: &'a BTreeMap<String, String>,
    effective_tier: AccessTier,
    constraints: &'a SandboxConstraints,
}

impl JobManager {
    pub fn new() -> Self {
        Self::default()
    }

    fn prune_finished_jobs(&self) {
        let Ok(mut map) = self.jobs.lock() else {
            return;
        };
        let now = Instant::now();
        map.retain(|_, job| {
            let Ok(g) = job.lock() else {
                return true;
            };
            if g.running {
                return true;
            }
            match g.finished_at {
                Some(t) => now.duration_since(t) < FINISHED_JOB_TTL,
                None => true,
            }
        });

        let mut finished: Vec<(String, Instant)> = map
            .iter()
            .filter_map(|(id, job)| {
                let g = job.lock().ok()?;
                if !g.running {
                    Some((id.clone(), g.finished_at.unwrap_or(now)))
                } else {
                    None
                }
            })
            .collect();

        if finished.len() > MAX_RETAINED_FINISHED_JOBS {
            finished.sort_by_key(|(_, t)| *t);
            let to_remove = finished.len() - MAX_RETAINED_FINISHED_JOBS;
            for (id, _) in finished.into_iter().take(to_remove) {
                map.remove(&id);
            }
        }
    }

    fn is_worktree_in_use(&self, canonical_wt: &Path) -> bool {
        let Ok(map) = self.jobs.lock() else {
            return false;
        };
        map.values().any(|job| {
            let Ok(g) = job.lock() else {
                return false;
            };
            if !g.running {
                return false;
            }
            let Some(ref wt) = g.worktree_path else {
                return false;
            };
            fs::canonicalize(wt)
                .map(|p| p == canonical_wt)
                .unwrap_or_else(|_| Path::new(wt) == canonical_wt)
        })
    }

    /// THE ONLY EXECUTION ENTRY POINT.
    /// Statically requires an `ApprovedExecution` token sealed by `ryukaku-policy`.
    pub async fn execute(&self, approved: ApprovedExecution) -> Result<ActionResult, SandboxError> {
        self.prune_finished_jobs();
        let constraints = approved.constraints().clone();
        let tier = approved.effective_tier();
        let caller_grant_id = approved.grant_id().to_owned();

        match approved.action() {
            Action::SysInfo => {
                let res = tokio::task::spawn_blocking(collect_host_resources)
                    .await
                    .map_err(|e| SandboxError::Io(format!("sysinfo worker failed: {e}")))?;
                Ok(ActionResult::SysInfo(res))
            }

            Action::FsRead { path, max_bytes } => {
                let p = path.clone();
                let mb = *max_bytes;
                tokio::task::spawn_blocking(move || safe_read_file(&p, mb, &constraints))
                    .await
                    .map_err(|e| SandboxError::Io(format!("fs_read worker failed: {e}")))?
            }

            Action::FsList { path, max_entries } => {
                let p = path.clone();
                let me = *max_entries;
                tokio::task::spawn_blocking(move || safe_list_dir(&p, me, &constraints))
                    .await
                    .map_err(|e| SandboxError::Io(format!("fs_list worker failed: {e}")))?
            }

            Action::FsWrite {
                path,
                content,
                expected_sha256,
                create_dirs,
            } => {
                let p = path.clone();
                let c = content.clone();
                let exp = expected_sha256.clone();
                let cd = *create_dirs;
                tokio::task::spawn_blocking(move || {
                    safe_write_file_atomic(&p, c.as_bytes(), exp.as_deref(), cd, &constraints)
                })
                .await
                .map_err(|e| SandboxError::Io(format!("fs_write worker failed: {e}")))?
            }

            Action::Exec {
                bin,
                args,
                cwd,
                env,
                async_job,
                ..
            } => {
                let resolved_cwd = match cwd {
                    Some(dir) => Some(resolve_existing_path(dir, &constraints)?),
                    None => constraints.allow_roots.first().cloned(),
                };
                if *async_job {
                    let spec = AsyncJobSpec {
                        grant_id: &caller_grant_id,
                        bin,
                        args,
                        cwd: resolved_cwd,
                        extra_env: env,
                        effective_tier: tier,
                        constraints: &constraints,
                    };
                    let job_id = self.spawn_async_job(spec, false, None).await?;
                    Ok(ActionResult::JobStarted { job_id })
                } else {
                    self.run_sync_exec(bin, args, resolved_cwd, env, tier, &constraints)
                        .await
                }
            }

            Action::JobPoll { job_id, offset } => self.poll_job(job_id, *offset, &caller_grant_id),

            Action::JobKill { job_id } => {
                let killed = self.kill_job(job_id, &caller_grant_id)?;
                Ok(ActionResult::JobKilled {
                    job_id: job_id.clone(),
                    killed,
                })
            }

            Action::WakeOnLan { .. } => {
                let target = constraints.wol_target.clone().ok_or_else(|| {
                    SandboxError::PolicyViolation(
                        "missing sealed WoL target in ApprovedExecution".to_owned(),
                    )
                })?;
                tokio::task::spawn_blocking(move || send_wol_packet(&target))
                    .await
                    .map_err(|e| SandboxError::Io(format!("wol worker failed: {e}")))?
            }

            Action::DelegateTask {
                workspace,
                agent,
                goal,
                use_worktree,
                ..
            } => {
                self.start_delegated_task(
                    DelegatedTaskRequest {
                        grant_id: &caller_grant_id,
                        workspace,
                        agent,
                        goal,
                        use_worktree: *use_worktree,
                        effective_tier: tier,
                    },
                    &constraints,
                )
                .await
            }

            Action::WorktreeMerge {
                workspace,
                worktree_path,
                target_branch,
                auto_commit,
                cleanup,
            } => {
                self.merge_delegated_worktree(
                    workspace,
                    worktree_path,
                    target_branch.as_deref(),
                    *auto_commit,
                    *cleanup,
                    &constraints,
                )
                .await
            }

            Action::WorktreeCleanup {
                workspace,
                worktree_path,
                force,
            } => {
                self.cleanup_delegated_worktrees(
                    workspace,
                    worktree_path.as_deref(),
                    *force,
                    &constraints,
                )
                .await
            }

            Action::TransferSendInit { .. } | Action::TransferRecvInit { .. } => {
                Err(SandboxError::Unsupported(
                    "transfers are handled by the node transfer coordinator".to_owned(),
                ))
            }
        }
    }

    async fn run_sync_exec_raw(
        &self,
        bin: &str,
        args: &[String],
        cwd: Option<PathBuf>,
        extra_env: &BTreeMap<String, String>,
        effective_tier: AccessTier,
        constraints: &SandboxConstraints,
    ) -> Result<(i32, Vec<u8>, Vec<u8>, u64), SandboxError> {
        let start = Instant::now();
        let (mut cmd, _landlock_guard) =
            build_sandboxed_command(bin, args, cwd, extra_env, effective_tier, constraints)?;
        let mut child = cmd
            .spawn()
            .map_err(|e| SandboxError::Io(format!("spawn `{bin}` failed: {e}")))?;
        drop(_landlock_guard);

        let pid = child.id();
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        // Drain pipes until EOF while capping stored bytes so the child NEVER gets SIGPIPE at 512 KiB.
        let stdout_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            if let Some(mut reader) = stdout_pipe {
                let mut chunk = [0u8; 4096];
                while let Ok(n) = reader.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    let avail = MAX_OUTPUT_BUFFER_BYTES.saturating_sub(buf.len());
                    if avail > 0 {
                        buf.extend_from_slice(&chunk[..n.min(avail)]);
                    }
                }
            }
            buf
        });
        let stderr_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            if let Some(mut reader) = stderr_pipe {
                let mut chunk = [0u8; 4096];
                while let Ok(n) = reader.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    let avail = MAX_OUTPUT_BUFFER_BYTES.saturating_sub(buf.len());
                    if avail > 0 {
                        buf.extend_from_slice(&chunk[..n.min(avail)]);
                    }
                }
            }
            buf
        });

        let timeout = Duration::from_secs(constraints.timeout_secs);
        let status = match tokio::time::timeout(timeout, child.wait()).await {
            Ok(Ok(st)) => {
                // Reap any backgrounded grandchildren in the process group so pipes close promptly.
                kill_process_group(pid);
                st
            }
            Ok(Err(e)) => {
                kill_process_group(pid);
                return Err(SandboxError::Io(format!("wait failed: {e}")));
            }
            Err(_) => {
                kill_process_group(pid);
                let _ = child.kill().await;
                return Err(SandboxError::Timeout {
                    timeout_secs: constraints.timeout_secs,
                });
            }
        };

        let raw_out = tokio::time::timeout(PIPE_DRAIN_TIMEOUT, stdout_task)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default();
        let raw_err = tokio::time::timeout(PIPE_DRAIN_TIMEOUT, stderr_task)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default();

        Ok((
            status.code().unwrap_or(-1),
            raw_out,
            raw_err,
            start.elapsed().as_millis() as u64,
        ))
    }

    async fn run_sync_exec(
        &self,
        bin: &str,
        args: &[String],
        cwd: Option<PathBuf>,
        extra_env: &BTreeMap<String, String>,
        effective_tier: AccessTier,
        constraints: &SandboxConstraints,
    ) -> Result<ActionResult, SandboxError> {
        let (exit_code, raw_out, raw_err, duration_ms) = self
            .run_sync_exec_raw(bin, args, cwd, extra_env, effective_tier, constraints)
            .await?;
        let (stdout, r1) =
            redact_secrets(&constraints.redaction, &String::from_utf8_lossy(&raw_out));
        let (stderr, r2) =
            redact_secrets(&constraints.redaction, &String::from_utf8_lossy(&raw_err));

        Ok(ActionResult::ExecCompleted {
            exit_code,
            stdout,
            stderr,
            duration_ms,
            redacted: r1 || r2,
        })
    }

    /// Runs `git` inside the full OS sandbox (`run_as_user`, Landlock, `PR_SET_NO_NEW_PRIVS`,
    /// cleared env, disabled git hooks/fsmonitor, and timeout).
    async fn run_sandboxed_git(
        &self,
        git_args: &[&str],
        cwd: &Path,
        constraints: &SandboxConstraints,
    ) -> Result<(i32, String, String), SandboxError> {
        let mut full_args = Vec::with_capacity(git_args.len() + 4);
        full_args.push("-c".to_owned());
        full_args.push("core.hooksPath=/dev/null".to_owned());
        full_args.push("-c".to_owned());
        full_args.push("core.fsmonitor=false".to_owned());
        for a in git_args {
            full_args.push((*a).to_owned());
        }
        let env = BTreeMap::new();
        let (code, out, err, _) = self
            .run_sync_exec_raw(
                "git",
                &full_args,
                Some(cwd.to_path_buf()),
                &env,
                AccessTier::WorkspaceWrite,
                constraints,
            )
            .await?;
        Ok((
            code,
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        ))
    }

    async fn spawn_async_job<'a>(
        &self,
        spec: AsyncJobSpec<'a>,
        is_delegated: bool,
        worktree_path: Option<String>,
    ) -> Result<String, SandboxError> {
        let AsyncJobSpec {
            grant_id,
            bin,
            args,
            cwd,
            extra_env,
            effective_tier,
            constraints,
        } = spec;
        let (mut cmd, _landlock_guard) =
            build_sandboxed_command(bin, args, cwd, extra_env, effective_tier, constraints)?;
        let mut child = cmd
            .spawn()
            .map_err(|e| SandboxError::Io(format!("spawn `{bin}` failed: {e}")))?;
        drop(_landlock_guard);

        let pid = child.id();
        let job_id = format!(
            "job-{}",
            random_hex::<8>().map_err(|e| SandboxError::Io(e.to_string()))?
        );

        let state = Arc::new(Mutex::new(JobState {
            grant_id: grant_id.to_owned(),
            pid,
            is_delegated,
            worktree_path,
            running: true,
            finished_at: None,
            exit_code: None,
            raw_stdout: Vec::new(),
            raw_stderr: Vec::new(),
            flushed_stdout_raw_len: 0,
            flushed_stderr_raw_len: 0,
            redacted_stdout: String::new(),
            redacted_stderr: String::new(),
            any_redacted: false,
            last_stderr_polled_len: 0,
            ndjson_parsed_raw_len: 0,
            cached_events: Vec::new(),
            last_events_polled_idx: 0,
            final_summary: None,
            redaction: constraints.redaction.clone(),
        }));

        if let Ok(mut map) = self.jobs.lock() {
            map.insert(job_id.clone(), Arc::clone(&state));
        }

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let timeout_secs = constraints.timeout_secs;

        let s_out = Arc::clone(&state);
        tokio::spawn(async move {
            if let Some(mut reader) = stdout_pipe {
                let mut chunk = [0u8; 4096];
                while let Ok(n) = reader.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    if let Ok(mut guard) = s_out.lock() {
                        let avail = MAX_OUTPUT_BUFFER_BYTES.saturating_sub(guard.raw_stdout.len());
                        if avail > 0 {
                            guard.raw_stdout.extend_from_slice(&chunk[..n.min(avail)]);
                        }
                    }
                }
            }
        });

        let s_err = Arc::clone(&state);
        tokio::spawn(async move {
            if let Some(mut reader) = stderr_pipe {
                let mut chunk = [0u8; 4096];
                while let Ok(n) = reader.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    if let Ok(mut guard) = s_err.lock() {
                        let avail = MAX_OUTPUT_BUFFER_BYTES.saturating_sub(guard.raw_stderr.len());
                        if avail > 0 {
                            guard.raw_stderr.extend_from_slice(&chunk[..n.min(avail)]);
                        }
                    }
                }
            }
        });

        let s_wait = Arc::clone(&state);
        tokio::spawn(async move {
            let exit_code =
                match tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait()).await {
                    Ok(Ok(st)) => {
                        kill_process_group(pid);
                        st.code().unwrap_or(-1)
                    }
                    Ok(Err(_)) => {
                        kill_process_group(pid);
                        -1
                    }
                    Err(_) => {
                        kill_process_group(pid);
                        let _ = child.kill().await;
                        -124 // timeout
                    }
                };
            if let Ok(mut guard) = s_wait.lock() {
                guard.running = false;
                guard.finished_at = Some(Instant::now());
                guard.pid = None;
                if guard.exit_code.is_none() {
                    guard.exit_code = Some(exit_code);
                }
            }
        });

        Ok(job_id)
    }

    async fn start_delegated_task(
        &self,
        request: DelegatedTaskRequest<'_>,
        constraints: &SandboxConstraints,
    ) -> Result<ActionResult, SandboxError> {
        let DelegatedTaskRequest {
            grant_id,
            workspace,
            agent,
            goal,
            use_worktree,
            effective_tier,
        } = request;
        let active_delegated = self
            .jobs
            .lock()
            .map(|m| {
                m.values()
                    .filter(|j| {
                        j.lock()
                            .map(|s| s.is_delegated && s.running)
                            .unwrap_or(false)
                    })
                    .count()
            })
            .unwrap_or(0);
        if active_delegated >= constraints.max_concurrent_tasks {
            return Err(SandboxError::ConcurrencyLimitReached {
                limit: constraints.max_concurrent_tasks,
            });
        }

        // Validate agent invocation BEFORE touching git worktrees.
        let (bin, args) = build_delegated_invocation(agent, goal, effective_tier)?;

        let ws_real = resolve_existing_path(workspace, constraints)?;
        let need_wt = use_worktree || constraints.require_git_worktree;
        let (run_dir, worktree_path) = if need_wt {
            let suffix = random_hex::<6>().map_err(|e| SandboxError::Io(e.to_string()))?;
            let wt_dir = ws_real
                .join(".ryukaku-worktrees")
                .join(format!("task-{suffix}"));
            let wt_str = wt_dir.to_string_lossy().into_owned();
            let branch = format!("ryukaku-task-{suffix}");
            let (code, _out, err) = self
                .run_sandboxed_git(
                    &["worktree", "add", "-b", &branch, "--", &wt_str],
                    &ws_real,
                    constraints,
                )
                .await?;
            if code != 0 {
                return Err(SandboxError::Io(format!(
                    "git worktree creation failed (required by delegation policy): {}",
                    err.trim()
                )));
            }
            (wt_dir, Some(wt_str))
        } else {
            (ws_real, None)
        };

        let mut env = BTreeMap::new();
        env.insert("RYUKAKU_DELEGATION_FENCE".to_owned(), "1".to_owned());
        env.insert(
            "RYUKAKU_EFFECTIVE_TIER".to_owned(),
            effective_tier.as_str().to_owned(),
        );

        let spec = AsyncJobSpec {
            grant_id,
            bin: &bin,
            args: &args,
            cwd: Some(run_dir),
            extra_env: &env,
            effective_tier,
            constraints,
        };
        let job_id = self
            .spawn_async_job(spec, true, worktree_path.clone())
            .await?;

        Ok(ActionResult::DelegatedTaskStarted {
            job_id,
            worktree_path,
            effective_tier,
        })
    }

    async fn merge_delegated_worktree(
        &self,
        workspace: &str,
        worktree_path: &str,
        target_branch: Option<&str>,
        auto_commit: bool,
        cleanup: bool,
        constraints: &SandboxConstraints,
    ) -> Result<ActionResult, SandboxError> {
        let ws_real = resolve_existing_path(workspace, constraints)?;
        let wt_real = resolve_existing_path(worktree_path, constraints)?;
        let wt_root = ws_real.join(".ryukaku-worktrees");
        if wt_real.parent() != Some(wt_root.as_path()) {
            return Err(SandboxError::PolicyViolation(
                "worktree_path must be a direct child of `<workspace>/.ryukaku-worktrees/`"
                    .to_owned(),
            ));
        }
        if self.is_worktree_in_use(&wt_real) {
            return Err(SandboxError::Conflict(
                "delegated task is still running in this worktree".to_owned(),
            ));
        }

        let (code, wt_branch_raw, err) = self
            .run_sandboxed_git(
                &["rev-parse", "--abbrev-ref", "HEAD"],
                &wt_real,
                constraints,
            )
            .await?;
        let wt_branch = wt_branch_raw.trim().to_owned();
        if code != 0 || wt_branch.is_empty() || wt_branch == "HEAD" {
            return Err(SandboxError::Conflict(format!(
                "cannot determine branch of worktree `{}`: {}",
                wt_real.display(),
                err.trim()
            )));
        }

        let (st_code, wt_status, st_err) = self
            .run_sandboxed_git(&["status", "--porcelain"], &wt_real, constraints)
            .await?;
        if st_code != 0 {
            return Err(SandboxError::Io(format!(
                "git status in worktree failed: {}",
                st_err.trim()
            )));
        }
        if !wt_status.trim().is_empty() {
            if !auto_commit {
                return Err(SandboxError::Conflict(
                    "worktree has uncommitted changes and auto_commit=false".to_owned(),
                ));
            }
            let (add_code, _, add_err) = self
                .run_sandboxed_git(&["add", "-A"], &wt_real, constraints)
                .await?;
            if add_code != 0 {
                return Err(SandboxError::Io(format!(
                    "git add in worktree failed: {}",
                    add_err.trim()
                )));
            }
            let commit_msg = format!("chore(ryukaku): delegated changes from {wt_branch}");
            let (cm_code, _, cm_err) = self
                .run_sandboxed_git(
                    &[
                        "-c",
                        "user.name=ryukaku",
                        "-c",
                        "user.email=ryukaku@localhost",
                        "commit",
                        "-m",
                        &commit_msg,
                    ],
                    &wt_real,
                    constraints,
                )
                .await?;
            if cm_code != 0 {
                return Err(SandboxError::Io(format!(
                    "git commit in worktree failed: {}",
                    cm_err.trim()
                )));
            }
        }

        let (_, cur_ws_branch_raw, _) = self
            .run_sandboxed_git(
                &["rev-parse", "--abbrev-ref", "HEAD"],
                &ws_real,
                constraints,
            )
            .await?;
        let cur_ws_branch = cur_ws_branch_raw.trim().to_owned();
        let actual_target = match target_branch {
            Some(tb) if !tb.is_empty() => {
                if tb != cur_ws_branch {
                    let (_, ws_dirty, _) = self
                        .run_sandboxed_git(&["status", "--porcelain"], &ws_real, constraints)
                        .await?;
                    if !ws_dirty.trim().is_empty() {
                        return Err(SandboxError::Conflict(format!(
                            "main workspace has uncommitted changes; cannot switch from `{cur_ws_branch}` to `{tb}`"
                        )));
                    }
                    let (co_code, _, co_err) = self
                        .run_sandboxed_git(&["checkout", tb, "--"], &ws_real, constraints)
                        .await?;
                    if co_code != 0 {
                        return Err(SandboxError::Conflict(format!(
                            "git checkout `{tb}` failed: {}",
                            co_err.trim()
                        )));
                    }
                }
                tb.to_owned()
            }
            _ => cur_ws_branch,
        };

        let (m_code, m_out, m_err) = self
            .run_sandboxed_git(
                &[
                    "-c",
                    "user.name=ryukaku",
                    "-c",
                    "user.email=ryukaku@localhost",
                    "merge",
                    "--no-edit",
                    "--",
                    &wt_branch,
                ],
                &ws_real,
                constraints,
            )
            .await?;
        if m_code != 0 {
            let _ = self
                .run_sandboxed_git(&["merge", "--abort"], &ws_real, constraints)
                .await;
            return Err(SandboxError::Conflict(format!(
                "merge conflict merging `{wt_branch}` into `{actual_target}`: {} {}",
                m_out.trim(),
                m_err.trim()
            )));
        }

        let (_, sha_raw, _) = self
            .run_sandboxed_git(&["rev-parse", "HEAD"], &ws_real, constraints)
            .await?;
        let commit_sha = sha_raw.trim().to_owned();
        let wt_str = wt_real.to_string_lossy().into_owned();

        let mut cleaned_up = false;
        if cleanup {
            let (rm_code, _, _) = self
                .run_sandboxed_git(
                    &["worktree", "remove", "--force", "--", &wt_str],
                    &ws_real,
                    constraints,
                )
                .await?;
            if rm_code == 0 {
                cleaned_up = true;
                if wt_branch.starts_with("ryukaku-task-") {
                    let _ = self
                        .run_sandboxed_git(
                            &["branch", "-d", "--", &wt_branch],
                            &ws_real,
                            constraints,
                        )
                        .await;
                }
            }
        }

        Ok(ActionResult::WorktreeMerged {
            worktree_path: wt_str,
            branch: wt_branch,
            target_branch: actual_target,
            commit_sha,
            cleaned_up,
        })
    }

    async fn cleanup_delegated_worktrees(
        &self,
        workspace: &str,
        worktree_path: Option<&str>,
        force: bool,
        constraints: &SandboxConstraints,
    ) -> Result<ActionResult, SandboxError> {
        let ws_real = resolve_existing_path(workspace, constraints)?;
        let wt_root = ws_real.join(".ryukaku-worktrees");

        let targets: Vec<PathBuf> = match worktree_path {
            Some(specific) => {
                let wt_real = resolve_existing_path(specific, constraints)?;
                if wt_real.parent() != Some(wt_root.as_path()) {
                    return Err(SandboxError::PolicyViolation(
                        "worktree_path must be a direct child of `<workspace>/.ryukaku-worktrees/`"
                            .to_owned(),
                    ));
                }
                if self.is_worktree_in_use(&wt_real) {
                    return Err(SandboxError::Conflict(format!(
                        "worktree `{}` is currently in use by a running job",
                        wt_real.display()
                    )));
                }
                vec![wt_real]
            }
            None => {
                if !wt_root.exists() {
                    return Ok(ActionResult::WorktreeCleaned {
                        removed_worktrees: Vec::new(),
                        removed_branches: Vec::new(),
                    });
                }
                let rd = fs::read_dir(&wt_root)
                    .map_err(|e| SandboxError::Io(format!("readdir worktrees failed: {e}")))?;
                let mut list = Vec::new();
                for entry in rd.flatten() {
                    let p = entry.path();
                    if let Ok(real_p) = fs::canonicalize(&p)
                        && real_p.is_dir()
                        && real_p.parent() == Some(wt_root.as_path())
                        && !self.is_worktree_in_use(&real_p)
                    {
                        list.push(real_p);
                    }
                }
                list.sort();
                list
            }
        };

        let mut removed_worktrees = Vec::new();
        let mut removed_branches = Vec::new();

        for wt_real in targets {
            let (_, wt_branch_raw, _) = self
                .run_sandboxed_git(
                    &["rev-parse", "--abbrev-ref", "HEAD"],
                    &wt_real,
                    constraints,
                )
                .await?;
            let wt_branch = wt_branch_raw.trim().to_owned();

            if !force {
                let (_, wt_status, _) = self
                    .run_sandboxed_git(&["status", "--porcelain"], &wt_real, constraints)
                    .await?;
                if !wt_status.trim().is_empty() {
                    return Err(SandboxError::Conflict(format!(
                        "worktree `{}` has uncommitted changes; merge first or pass force=true",
                        wt_real.display()
                    )));
                }
                if !wt_branch.is_empty() && wt_branch != "HEAD" {
                    let (anc_code, _, _) = self
                        .run_sandboxed_git(
                            &["merge-base", "--is-ancestor", &wt_branch, "HEAD"],
                            &ws_real,
                            constraints,
                        )
                        .await?;
                    if anc_code != 0 {
                        return Err(SandboxError::Conflict(format!(
                            "worktree branch `{wt_branch}` has unmerged commits; merge first or pass force=true"
                        )));
                    }
                }
            }

            let wt_str = wt_real.to_string_lossy().into_owned();
            let rm_args: Vec<&str> = if force {
                vec!["worktree", "remove", "--force", "--", &wt_str]
            } else {
                vec!["worktree", "remove", "--", &wt_str]
            };
            let (rm_code, _, rm_err) = self
                .run_sandboxed_git(&rm_args, &ws_real, constraints)
                .await?;
            if rm_code != 0 {
                return Err(SandboxError::Io(format!(
                    "git worktree remove `{wt_str}` failed: {}",
                    rm_err.trim()
                )));
            }
            removed_worktrees.push(wt_str);

            if wt_branch.starts_with("ryukaku-task-") {
                let br_flag = if force { "-D" } else { "-d" };
                let (b_code, _, _) = self
                    .run_sandboxed_git(
                        &["branch", br_flag, "--", &wt_branch],
                        &ws_real,
                        constraints,
                    )
                    .await?;
                if b_code == 0 {
                    removed_branches.push(wt_branch);
                }
            }
        }

        let _ = self
            .run_sandboxed_git(&["worktree", "prune"], &ws_real, constraints)
            .await;

        Ok(ActionResult::WorktreeCleaned {
            removed_worktrees,
            removed_branches,
        })
    }

    pub fn poll_job(
        &self,
        job_id: &str,
        offset: u64,
        caller_grant_id: &str,
    ) -> Result<ActionResult, SandboxError> {
        let entry = self
            .jobs
            .lock()
            .ok()
            .and_then(|m| m.get(job_id).cloned())
            .ok_or_else(|| SandboxError::JobNotFound(job_id.to_owned()))?;

        let mut guard = entry
            .lock()
            .map_err(|_| SandboxError::Io("job lock poisoned".to_owned()))?;
        if guard.grant_id != caller_grant_id {
            return Err(SandboxError::PolicyViolation(format!(
                "job `{job_id}` belongs to a different session grant"
            )));
        }

        guard.flush_redacted();

        let off = snap_char_boundary(&guard.redacted_stdout, offset as usize);
        let stdout_chunk = guard.redacted_stdout[off..].to_owned();
        let next_offset = guard.redacted_stdout.len() as u64;

        let stderr_chunk = if offset == 0 {
            guard.last_stderr_polled_len = guard.redacted_stderr.len();
            guard.redacted_stderr.clone()
        } else {
            let err_off = snap_char_boundary(&guard.redacted_stderr, guard.last_stderr_polled_len);
            guard.last_stderr_polled_len = guard.redacted_stderr.len();
            guard.redacted_stderr[err_off..].to_owned()
        };

        let structured_events = if guard.is_delegated {
            if offset == 0 {
                guard.last_events_polled_idx = guard.cached_events.len();
                guard.cached_events.clone()
            } else {
                let idx = guard.last_events_polled_idx.min(guard.cached_events.len());
                guard.last_events_polled_idx = guard.cached_events.len();
                guard.cached_events[idx..].to_owned()
            }
        } else {
            Vec::new()
        };

        Ok(ActionResult::JobStatus {
            job_id: job_id.to_owned(),
            running: guard.running,
            exit_code: guard.exit_code,
            stdout_chunk,
            stderr_chunk,
            next_offset,
            redacted: guard.any_redacted,
            structured_events,
            final_summary: guard.final_summary.clone(),
            worktree_path: guard.worktree_path.clone(),
        })
    }

    pub fn kill_job(&self, job_id: &str, caller_grant_id: &str) -> Result<bool, SandboxError> {
        let entry = self
            .jobs
            .lock()
            .ok()
            .and_then(|m| m.get(job_id).cloned())
            .ok_or_else(|| SandboxError::JobNotFound(job_id.to_owned()))?;
        let mut guard = entry
            .lock()
            .map_err(|_| SandboxError::Io("job lock poisoned".to_owned()))?;
        if guard.grant_id != caller_grant_id {
            return Err(SandboxError::PolicyViolation(format!(
                "job `{job_id}` belongs to a different session grant"
            )));
        }
        if guard.running {
            kill_process_group(guard.pid.take());
            guard.running = false;
            guard.finished_at = Some(Instant::now());
            guard.exit_code = Some(-9);
            return Ok(true);
        }
        Ok(false)
    }

    /// Global Kill Switch: immediately SIGKILLs all running process groups on this device.
    pub fn kill_all(&self) -> usize {
        let mut killed = 0;
        if let Ok(map) = self.jobs.lock() {
            for job in map.values() {
                if let Ok(mut guard) = job.lock()
                    && guard.running
                {
                    kill_process_group(guard.pid.take());
                    guard.running = false;
                    guard.finished_at = Some(Instant::now());
                    guard.exit_code = Some(-9);
                    killed += 1;
                }
            }
        }
        killed
    }
}

fn build_sandboxed_command(
    bin: &str,
    args: &[String],
    cwd: Option<PathBuf>,
    extra_env: &BTreeMap<String, String>,
    effective_tier: AccessTier,
    constraints: &SandboxConstraints,
) -> Result<(Command, Option<PreparedLandlock>), SandboxError> {
    let resolved_user: Option<ResolvedUser> =
        resolve_run_as_user(constraints.run_as_user.as_deref())?;
    let landlock_guard = prepare_landlock(
        constraints.landlock,
        &constraints.allow_roots,
        effective_tier,
    )?;

    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("LANG", "C.UTF-8")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_COUNT", "3")
        .env("GIT_CONFIG_KEY_0", "core.fsmonitor")
        .env("GIT_CONFIG_VALUE_0", "false")
        .env("GIT_CONFIG_KEY_1", "core.hooksPath")
        .env("GIT_CONFIG_VALUE_1", "/dev/null")
        .env("GIT_CONFIG_KEY_2", "diff.external")
        .env("GIT_CONFIG_VALUE_2", "");

    if let Some(ref user) = resolved_user {
        cmd.env("HOME", &user.home);
    }
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }

    #[cfg(windows)]
    {
        cmd.creation_flags(0x0000_0200);
    }

    #[cfg(unix)]
    {
        let landlock_fd = landlock_guard.as_ref().map(PreparedLandlock::raw_fd);
        let max_mem_bytes = constraints.max_memory_mb.saturating_mul(1024 * 1024);
        let apply_rlimit_data =
            !extra_env.contains_key("RYUKAKU_DELEGATION_FENCE") && max_mem_bytes > 0;

        #[allow(
            unsafe_code,
            reason = "stdio sandbox setup relies on raw libc rlimit/prctl syscalls"
        )]
        // SAFETY: `pre_exec` runs in a forked child; everything below is async-signal-safe and
        // performs no allocation, so it stays sound between `fork` and `execve`.
        unsafe {
            cmd.pre_exec(move || {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                let zero = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                let _ = libc::setrlimit(libc::RLIMIT_CORE, &zero);

                let mut nofile = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::getrlimit(libc::RLIMIT_NOFILE, &mut nofile) == 0 && nofile.rlim_cur > 1024
                {
                    nofile.rlim_cur = 1024.min(nofile.rlim_max);
                    let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &nofile);
                }

                #[cfg(target_os = "linux")]
                if apply_rlimit_data {
                    #[allow(
                        clippy::cast_possible_truncation,
                        reason = "RLIMIT_DATA is byte-denominated; max_memory_mb is a small policy bound"
                    )]
                    let lim = max_mem_bytes as libc::rlim_t;
                    let mut data_lim = libc::rlimit {
                        rlim_cur: 0,
                        rlim_max: 0,
                    };
                    if libc::getrlimit(libc::RLIMIT_DATA, &mut data_lim) == 0 {
                        let target = if data_lim.rlim_max == libc::RLIM_INFINITY {
                            lim
                        } else {
                            lim.min(data_lim.rlim_max)
                        };
                        let r = libc::rlimit {
                            rlim_cur: target,
                            rlim_max: target,
                        };
                        let _ = libc::setrlimit(libc::RLIMIT_DATA, &r);
                    }
                }
                #[cfg(not(target_os = "linux"))]
                let _ = apply_rlimit_data;

                if let Some(ref user) = resolved_user {
                    crate::privdrop::apply_privdrop_in_child(user)?;
                }

                #[cfg(target_os = "linux")]
                {
                    if let Some(fd) = landlock_fd {
                        PreparedLandlock::apply_in_child(fd)?;
                    } else {
                        let _ = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                    }
                }
                #[cfg(not(target_os = "linux"))]
                let _ = landlock_fd;

                Ok(())
            });
        }
    }

    Ok((cmd, landlock_guard))
}

#[cfg(unix)]
fn kill_process_group(pid: Option<u32>) {
    if let Some(p) = pid
        && let Ok(pgid) = i32::try_from(p)
        && pgid > 0
    {
        #[allow(
            unsafe_code,
            reason = "signalling a whole process group has no safe libc wrapper"
        )]
        // SAFETY: `pgid` is a validated positive process-group id; `kill` only sets errno on failure.
        unsafe {
            let _ = libc::kill(-pgid, libc::SIGKILL);
        }
    }
}

#[cfg(not(unix))]
fn kill_process_group(_pid: Option<u32>) {}
