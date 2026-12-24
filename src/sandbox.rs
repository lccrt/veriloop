//! Layer 1: Rootless Linux kernel sandbox (cgroups v2 + user/PID/mount/net namespaces).

use nix as _;
use std::path::PathBuf;
use std::time::Duration;

/// Resource ceilings enforced by the Linux kernel via cgroups v2 + supervisor timer.
#[derive(Debug, Clone)]
pub struct SandboxLimits {
    /// Hard RAM cap in bytes (`memory.max`, with `memory.swap.max = 0`).
    pub memory_max_bytes: u64,
    /// Maximum concurrent processes/threads (`pids.max`).
    pub pids_max: u32,
    /// CPU quota microseconds per 100_000us period (`cpu.max`), e.g. 100_000 = 1 core.
    pub cpu_quota_us_per_100ms: u32,
    /// Wall-clock deadline enforced by parent supervisor before `cgroup.kill`.
    pub wall_timeout: Duration,
}

/// How the sandboxed workload terminated, proven from wait status + cgroup v2 `*.events`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Termination {
    Exited(i32),
    Signaled(i32),
    OomKilled,
    TimedOut,
}

/// Complete record of a single isolated execution phase.
#[derive(Debug, Clone)]
pub struct SandboxOutcome {
    pub termination: Termination,
    pub wall_time: Duration,
    pub memory_peak_bytes: u64,
    pub pids_fork_rejected: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Infrastructure/setup errors (distinct from candidate failures -> maps to `UNVERIFIED_INFRA`).
#[derive(Debug)]
pub struct SandboxError {
    pub context: String,
}

/// Milestone 1A starter target: RAII guard owning an ephemeral cgroup v2 leaf directory.
pub struct CgroupGuard {
    path: PathBuf,
}

impl CgroupGuard {
    pub fn create(_run_id: &str, _limits: &SandboxLimits) -> Result<Self, SandboxError> {
        todo!()
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for CgroupGuard {
    fn drop(&mut self) {
        // Milestone 1A: write "1" to cgroup.kill and remove directory once unpopulated.
    }
}
