use nodectl_contracts::ports::{CommandOutput, CommandSpec, ProcessRunner};
use nodectl_kernel::{DomainError, ErrorCode};
use std::{
    cell::Cell,
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    process::Command,
    thread,
    time::{Duration, Instant},
};

thread_local! {
    static ACTIVE_LEASE_FD: Cell<Option<i32>> = const { Cell::new(None) };
}

/// Scoped RAII guard marking an exclusive lock FD as inheritable by long-running child
/// processes so orphaned children cannot outlive the lock boundary unnoticed.
pub struct LeaseGuard {
    previous: Option<i32>,
}

impl LeaseGuard {
    pub fn hold(file: &File) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let fd = file.as_raw_fd();
            let previous = ACTIVE_LEASE_FD.with(|cell| cell.replace(Some(fd)));
            Self { previous }
        }
        #[cfg(not(unix))]
        {
            let _ = file;
            Self { previous: None }
        }
    }
}

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        ACTIVE_LEASE_FD.with(|cell| cell.set(self.previous));
    }
}

/// Configure `command` to inherit the active lease FD (clearing `FD_CLOEXEC` in child `pre_exec`)
/// and isolate its process group on Unix.
pub fn configure_child(command: &mut Command, isolate_process_group: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let lease_fd = ACTIVE_LEASE_FD.with(Cell::get);
        // SAFETY: Only async-signal-safe syscalls (`fcntl`, `setpgid`) run between `fork` and `exec`.
        unsafe {
            command.pre_exec(move || {
                if isolate_process_group {
                    let _ = libc::setpgid(0, 0);
                }
                if let Some(fd) = lease_fd {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags >= 0 {
                        let _ = libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                    }
                }
                Ok(())
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (command, isolate_process_group);
    }
}

fn terminate_process_group(child: &mut std::process::Child, isolated_group: bool) {
    #[cfg(unix)]
    if isolated_group {
        let pid = child.id() as libc::pid_t;
        // SAFETY: Sending signals to a freshly created child process group (`-pid`).
        unsafe {
            let _ = libc::kill(-pid, libc::SIGTERM);
        }
        thread::sleep(Duration::from_millis(150));
        unsafe {
            let _ = libc::kill(-pid, libc::SIGKILL);
        }
        let _ = child.wait();
        return;
    }
    let _ = isolated_group;
    let _ = child.kill();
    let _ = child.wait();
}

pub fn linux_root() -> Result<(), DomainError> {
    if !cfg!(target_os = "linux") {
        return Err(DomainError::new(
            ErrorCode::RuntimeFailed,
            "host operations require Linux with systemd",
        ));
    }
    #[cfg(unix)]
    {
        // SAFETY: `geteuid` is thread-safe and always succeeds.
        if unsafe { libc::geteuid() } != 0 {
            return Err(DomainError::new(
                ErrorCode::Forbidden,
                "host operations require root privileges",
            ));
        }
    }
    Ok(())
}

pub fn trusted_binary(path: &Path) -> Result<(), DomainError> {
    let meta = fs::metadata(path)
        .map_err(|e| DomainError::io(format!("stat binary {}", path.display()), e))?;
    if !meta.is_file() {
        return Err(DomainError::new(
            ErrorCode::DependencyMissing,
            format!("missing executable: {}", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != 0 || (meta.mode() & 0o022 != 0) || (meta.mode() & 0o111 == 0) {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                format!(
                    "executable must be root-owned and non-writable by group/others: {}",
                    path.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Safe production subprocess runner with cleared env, file-backed pipe buffers (deadlock-free),
/// hard timeout, process-group kill, and credential-safe error reporting.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostProcessRunner;

impl HostProcessRunner {
    pub fn run_utf8(&self, program: &str, args: &[&str]) -> Result<String, DomainError> {
        let out = self.run(&CommandSpec::new(program, args.iter().copied()))?;
        String::from_utf8(out.stdout).map_err(|_| {
            DomainError::new(ErrorCode::RuntimeFailed, "tool returned non-UTF-8 output")
        })
    }
}

impl ProcessRunner for HostProcessRunner {
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, DomainError> {
        let mut out_file =
            tempfile::tempfile().map_err(|e| DomainError::io("create stdout buffer", e))?;
        let mut err_file =
            tempfile::tempfile().map_err(|e| DomainError::io("create stderr buffer", e))?;
        let mut stdin_file =
            tempfile::tempfile().map_err(|e| DomainError::io("create stdin buffer", e))?;

        if let Some(data) = &spec.stdin {
            stdin_file
                .write_all(data)
                .map_err(|e| DomainError::io("write child stdin", e))?;
        }
        stdin_file
            .seek(SeekFrom::Start(0))
            .map_err(|e| DomainError::io("rewind child stdin", e))?;

        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .env_clear()
            .env(
                "PATH",
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            )
            .env("LC_ALL", "C");
        for (k, v) in &spec.env {
            cmd.env(k, v);
        }
        cmd.stdin(stdin_file)
            .stdout(
                out_file
                    .try_clone()
                    .map_err(|e| DomainError::io("clone stdout fd", e))?,
            )
            .stderr(
                err_file
                    .try_clone()
                    .map_err(|e| DomainError::io("clone stderr fd", e))?,
            );

        if spec.inherit_proxy_env {
            for key in [
                "HTTPS_PROXY",
                "HTTP_PROXY",
                "NO_PROXY",
                "https_proxy",
                "http_proxy",
                "no_proxy",
            ] {
                if let Some(val) = std::env::var_os(key) {
                    cmd.env(key, val);
                }
            }
        }
        if let Some(cwd) = &spec.cwd {
            cmd.current_dir(cwd);
        }

        let isolated_group = cfg!(unix);
        configure_child(&mut cmd, isolated_group);

        let mut child = cmd.spawn().map_err(|e| {
            DomainError::new(
                ErrorCode::RuntimeFailed,
                format!("cannot start tool {}", spec.program),
            )
            .with_source(e)
        })?;

        let started = Instant::now();
        let status = loop {
            if let Some(status) = child
                .try_wait()
                .map_err(|e| DomainError::io("poll child process", e))?
            {
                break status;
            }
            if started.elapsed() > spec.timeout {
                terminate_process_group(&mut child, isolated_group);
                return Err(DomainError::new(
                    ErrorCode::RuntimeFailed,
                    format!("tool timed out: {}", spec.program),
                ));
            }
            thread::sleep(Duration::from_millis(25));
        };

        out_file
            .seek(SeekFrom::Start(0))
            .map_err(|e| DomainError::io("rewind stdout", e))?;
        err_file
            .seek(SeekFrom::Start(0))
            .map_err(|e| DomainError::io("rewind stderr", e))?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        out_file
            .take(4 * 1024 * 1024)
            .read_to_end(&mut stdout)
            .map_err(|e| DomainError::io("read stdout", e))?;
        err_file
            .take(1024 * 1024)
            .read_to_end(&mut stderr)
            .map_err(|e| DomainError::io("read stderr", e))?;

        if !status.success() && !spec.allow_non_zero {
            let summary = summarize_failure(&stderr, &stdout);
            let detail = if summary.is_empty() {
                format!(
                    "tool failed: {} (exit {})",
                    spec.program,
                    status.code().unwrap_or(-1)
                )
            } else {
                format!(
                    "tool failed: {} (exit {}): {}",
                    spec.program,
                    status.code().unwrap_or(-1),
                    summary
                )
            };
            return Err(DomainError::new(ErrorCode::RuntimeFailed, detail));
        }

        Ok(CommandOutput {
            exit_code: status.code().unwrap_or(0),
            stdout,
            stderr,
        })
    }
}

fn summarize_failure(stderr: &[u8], stdout: &[u8]) -> String {
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(stderr),
        String::from_utf8_lossy(stdout)
    );
    let tail: Vec<&str> = combined
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .rev()
        .take(3)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let joined = tail.join(" | ");
    let mut out = String::new();
    for (idx, ch) in joined.chars().enumerate() {
        if idx >= 240 {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_echo_and_enforces_timeout() {
        let runner = HostProcessRunner;
        let out = runner.run_utf8("/bin/echo", &["ok"]).unwrap();
        assert_eq!(out.trim(), "ok");

        let spec = CommandSpec::new("/bin/sleep", ["2"]).with_timeout(Duration::from_millis(80));
        let err = runner.run(&spec).unwrap_err();
        assert_eq!(err.code, ErrorCode::RuntimeFailed);
    }
}
