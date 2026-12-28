use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use std::{fs, thread};

#[derive(Debug, Clone)]
pub struct SandboxLimits {
    pub memory_max_bytes: u64,
    pub pids_max: u32,
    pub cpu_quota_us_per_100ms: u32,
    pub wall_timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Termination {
    Exited(i32),
    Signaled(i32),
    OomKilled,
    TimedOut,
}

#[derive(Debug, Clone)]
pub struct SandboxOutcome {
    pub termination: Termination,
    pub wall_time: Duration,
    pub memory_peak_bytes: u64,
    pub pids_fork_rejected: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}
#[derive(Debug)]
pub struct SandboxError {
    pub context: String,
}

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const VERILOOP_GROUP_NAME: &str = "veriloop";
const REQUIRED_CONTROLLERS: [&str; 3] = ["cpu", "memory", "pids"];
const ENABLE_CONTROLLERS_CMD: &str = "+cpu +memory +pids";

impl SandboxError {
    fn new(context: impl Into<String>) -> Self {
        Self {
            context: context.into(),
        }
    }
}

fn parse_cgroup_v2_path(proc_cgroup: &str) -> Result<&str, SandboxError> {
    proc_cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or_else(|| SandboxError::new("no cgroup v2 (0::) entry found in /proc/self/cgroup"))
}

fn has_required_controllers(subtree_control: &str) -> bool {
    let enabled: Vec<&str> = subtree_control.split_whitespace().collect();
    REQUIRED_CONTROLLERS
        .iter()
        .all(|required| enabled.contains(required))
}

fn find_or_create_veriloop_root_at(
    cgroup_root: &Path,
    self_cgroup_rel: &str,
) -> Result<PathBuf, SandboxError> {
    let start = cgroup_root.join(self_cgroup_rel.trim_start_matches('/'));
    let mut last_err: Option<String> = None;

    let mut current = Some(start.as_path());
    while let Some(dir) = current {
        if !dir.starts_with(cgroup_root) {
            break;
        }

        if let Ok(subtree) = fs::read_to_string(dir.join("cgroup.subtree_control"))
            && has_required_controllers(&subtree)
        {
            let candidate = dir.join(VERILOOP_GROUP_NAME);
            let created = match fs::create_dir(&candidate) {
                Ok(()) => true,
                Err(e) if e.kind() == ErrorKind::AlreadyExists && candidate.is_dir() => false,
                Err(e) => {
                    last_err = Some(format!("create {}: {e}", candidate.display()));
                    current = dir.parent();
                    continue;
                }
            };

            match fs::write(
                candidate.join("cgroup.subtree_control"),
                ENABLE_CONTROLLERS_CMD,
            ) {
                Ok(()) => return Ok(candidate),
                Err(e) => {
                    if created {
                        let _ = fs::remove_dir(&candidate);
                    }
                    last_err = Some(format!(
                        "enable controllers on {}: {e}",
                        candidate.display()
                    ));
                }
            }
        }

        current = dir.parent();
    }

    let detail = last_err
        .map(|e| format!(" (last error: {e})"))
        .unwrap_or_default();
    Err(SandboxError::new(format!(
        "could not find a writable cgroup v2 ancestor with cpu/memory/pids starting from {}{}",
        start.display(),
        detail
    )))
}

fn find_or_create_veriloop_root() -> Result<PathBuf, SandboxError> {
    let proc_cgroup = fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| SandboxError::new(format!("read /proc/self/cgroup: {e}")))?;
    let rel_path = parse_cgroup_v2_path(&proc_cgroup)?;
    find_or_create_veriloop_root_at(Path::new(CGROUP_ROOT), rel_path)
}

fn validate_run_id(run_id: &str) -> Result<(), SandboxError> {
    if !(1..=64).contains(&run_id.len()) {
        return Err(SandboxError::new("run id must be 1..=64 characters"));
    }
    if !run_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(SandboxError::new(
            "run_id may only contain ASCII letters, digits, '-' or '_'",
        ));
    }

    Ok(())
}

fn check_limits(limits: &SandboxLimits) -> Result<(), SandboxError> {
    if limits.memory_max_bytes < 4096 {
        return Err(SandboxError::new(
            "memory_max_bytes cannot be less than 4096",
        ));
    }
    if limits.pids_max == 0 {
        return Err(SandboxError::new("pids_max cannot be 0"));
    }
    if limits.cpu_quota_us_per_100ms == 0 {
        return Err(SandboxError::new("cpu_quota_us_per_100ms cannot be 0"));
    }
    if limits.wall_timeout.is_zero() {
        return Err(SandboxError::new("wall_timeout cannot be 0"));
    }

    Ok(())
}

fn write_cgroup_file(leaf_dir: &Path, file_name: &str, value: &str) -> Result<(), SandboxError> {
    let path = leaf_dir.join(file_name);
    match fs::write(path, value) {
        Ok(()) => Ok(()),
        Err(e) => Err(SandboxError::new(format!(
            "error writing cgroup file {}: {e}",
            file_name
        ))),
    }
}

fn parse_event_counter(contents: &str, key: &str) -> Result<u64, SandboxError> {
    let value = contents
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(' ')?;
            (k == key).then_some(v)
        })
        .ok_or_else(|| SandboxError::new(format!("key not found: {}", key)))?;

    value
        .trim()
        .parse::<u64>()
        .map_err(|_| SandboxError::new(format!("could not parse key {key} {} to u64", value)))
}

pub struct CgroupGuard {
    path: PathBuf,
}

#[derive(Default, Debug)]
pub struct CgroupStats {
    pub oom_kill: u64,
    pub peak_ram: u64,
    pub pids_fork_rejected: u64,
}

impl CgroupGuard {
    pub fn create(run_id: &str, limits: &SandboxLimits) -> Result<Self, SandboxError> {
        validate_run_id(run_id)?;
        check_limits(limits)?;

        let veriloop_dir = find_or_create_veriloop_root()?;
        let leaf_path = veriloop_dir.join(format!("{}-{run_id}", std::process::id()));

        match fs::create_dir(&leaf_path) {
            Ok(()) => true,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                return Err(SandboxError::new("leaf path already exists"));
            }
            Err(e) => {
                return Err(SandboxError {
                    context: format!("create leaf cgroup {}: {e}", leaf_path.display()),
                });
            }
        };

        let guard = Self { path: leaf_path };

        write_cgroup_file(
            &guard.path,
            "memory.max",
            &limits.memory_max_bytes.to_string(),
        )?;
        write_cgroup_file(&guard.path, "memory.swap.max", "0")?;
        write_cgroup_file(&guard.path, "memory.oom.group", "1")?;

        write_cgroup_file(&guard.path, "pids.max", &limits.pids_max.to_string())?;

        let cpu_max = format!("{} 100000", limits.cpu_quota_us_per_100ms);
        write_cgroup_file(&guard.path, "cpu.max", &cpu_max)?;

        Ok(guard)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn add_pid(&self, pid: u32) -> Result<(), SandboxError> {
        if pid == 0 {
            return Err(SandboxError::new("can't add self (PID 0) as child"));
        }

        write_cgroup_file(self.path(), "cgroup.procs", &pid.to_string())
    }

    pub fn read_stats(&self) -> Result<CgroupStats, SandboxError> {
        let mut stats = CgroupStats::default();

        let fields = [
            ("memory.events", Some("oom_kill"), &mut stats.oom_kill),
            ("memory.peak", None, &mut stats.peak_ram),
            ("pids.events", Some("max"), &mut stats.pids_fork_rejected),
        ];

        for (file, key, target) in fields {
            let path = self.path.join(file);
            let contents = fs::read_to_string(&path).map_err(|e| {
                SandboxError::new(format!("error while reading {}: {e}", path.display()))
            })?;

            *target = match key {
                Some(k) => parse_event_counter(&contents, k)?,
                None => contents.trim().parse::<u64>().map_err(|e| {
                    SandboxError::new(format!("error while parsing {}: {e}", path.display()))
                })?,
            };
        }

        Ok(stats)
    }
}

impl Drop for CgroupGuard {
    fn drop(&mut self) {
        let _ = fs::write(self.path.join("cgroup.kill"), "1");

        let deadline = Instant::now() + Duration::from_millis(500);
        loop {
            match fs::remove_dir(&self.path) {
                Ok(()) => return,
                Err(e) if e.kind() == ErrorKind::NotFound => return,
                Err(e) if e.kind() == ErrorKind::ResourceBusy => {
                    if Instant::now() < deadline {
                        thread::sleep(Duration::from_millis(5));
                    } else {
                        eprintln!("timed out removing cgroup {}: {e}", self.path.display());
                        return;
                    }
                }
                Err(e) => {
                    eprintln!("failed to remove cgroup {}: {e}", self.path.display());
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
