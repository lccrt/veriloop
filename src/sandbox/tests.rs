use super::*;

use std::os::unix::process::ExitStatusExt;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "veriloop_test_{label}_{}_{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp test root");
    dir
}

#[test]
fn parses_cgroup_v2_line() {
    let sample =
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-ghostty-1234.scope\n";
    assert_eq!(
        parse_cgroup_v2_path(sample).unwrap(),
        "/user.slice/user-1000.slice/user@1000.service/app.slice/app-ghostty-1234.scope"
    );

    let hybrid = "1:name=systemd:/user.slice\n0::/user.slice/app.slice\n";
    assert_eq!(
        parse_cgroup_v2_path(hybrid).unwrap(),
        "/user.slice/app.slice"
    );

    assert!(parse_cgroup_v2_path("1:name=systemd:/only-v1\n").is_err());
}

#[test]
fn checks_controllers_as_whole_tokens() {
    assert!(has_required_controllers("cpu memory pids\n"));
    assert!(has_required_controllers("cpuset cpu io memory pids"));
    assert!(!has_required_controllers("cpuset memory pids"));
    assert!(!has_required_controllers(""));
}

#[test]
fn walks_up_to_first_delegated_ancestor_and_reuses_it() {
    let root = unique_temp_dir("walk_up");
    let app_slice = root.join("user.slice/user-1000.slice/user@1000.service/app.slice");
    let ghostty_scope = app_slice.join("app-ghostty-1234.scope");
    fs::create_dir_all(&ghostty_scope).unwrap();

    // Leaf scope has processes, so subtree_control is empty.
    fs::write(ghostty_scope.join("cgroup.subtree_control"), "\n").unwrap();
    // Ancestor app.slice delegates cpu, memory, and pids.
    fs::write(
        app_slice.join("cgroup.subtree_control"),
        "cpu io memory pids\n",
    )
    .unwrap();

    let rel = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-ghostty-1234.scope";
    let first = find_or_create_veriloop_root_at(&root, rel).unwrap();
    assert_eq!(first, app_slice.join("veriloop"));
    assert_eq!(
        fs::read_to_string(first.join("cgroup.subtree_control")).unwrap(),
        "+cpu +memory +pids"
    );

    // Calling again should reuse the existing veriloop directory cleanly.
    let second = find_or_create_veriloop_root_at(&root, rel).unwrap();
    assert_eq!(second, first);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn errors_when_no_ancestor_enables_controllers() {
    let root = unique_temp_dir("no_controllers");
    let leaf = root.join("a/b");
    fs::create_dir_all(&leaf).unwrap();
    fs::write(leaf.join("cgroup.subtree_control"), "").unwrap();
    fs::write(root.join("a/cgroup.subtree_control"), "memory pids").unwrap();
    fs::write(root.join("cgroup.subtree_control"), "cpuset memory").unwrap();

    let err = find_or_create_veriloop_root_at(&root, "/a/b").unwrap_err();
    assert!(
        err.context
            .contains("could not find a writable cgroup v2 ancestor")
    );

    let _ = fs::remove_dir_all(&root);
}

fn sample_limits() -> SandboxLimits {
    SandboxLimits {
        memory_max_bytes: 64 * 1024 * 1024, // 64 MiB (page-aligned)
        pids_max: 32,
        cpu_quota_us_per_100ms: 50_000, // 0.5 CPU core
        wall_timeout: Duration::from_secs(5),
    }
}

fn unique_run_id(label: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .subsec_nanos();
    format!("test-{label}-{}-{nanos}", std::process::id())
}

#[test]
fn validates_run_id() {
    assert!(validate_run_id("run-1").is_ok());
    assert!(validate_run_id("Job_42").is_ok());
    assert!(validate_run_id(&"a".repeat(64)).is_ok());

    for bad in ["", "../escape", "/abs", "a/b", "has space", "bad.dot"] {
        assert!(validate_run_id(bad).is_err(), "expected {bad:?} to fail");
    }
    assert!(validate_run_id(&"a".repeat(65)).is_err());
}

#[test]
fn checks_sandbox_limits() {
    assert!(check_limits(&sample_limits()).is_ok());

    let mut bad_mem_zero = sample_limits();
    bad_mem_zero.memory_max_bytes = 0;
    assert!(check_limits(&bad_mem_zero).is_err());

    let mut bad_mem_subpage = sample_limits();
    bad_mem_subpage.memory_max_bytes = 4095;
    assert!(check_limits(&bad_mem_subpage).is_err());

    let mut bad_pids = sample_limits();
    bad_pids.pids_max = 0;
    assert!(check_limits(&bad_pids).is_err());

    let mut bad_cpu = sample_limits();
    bad_cpu.cpu_quota_us_per_100ms = 0;
    assert!(check_limits(&bad_cpu).is_err());

    let mut bad_timeout = sample_limits();
    bad_timeout.wall_timeout = Duration::ZERO;
    assert!(check_limits(&bad_timeout).is_err());
}

#[test]
fn creates_applies_limits_and_cleans_up_real_cgroup() {
    let limits = sample_limits();
    let run_id = unique_run_id("limits");

    let guard = CgroupGuard::create(&run_id, &limits).expect("create real cgroup");
    let leaf = guard.path().to_path_buf();
    assert!(leaf.is_dir());

    let read = |name: &str| {
        fs::read_to_string(leaf.join(name))
            .unwrap_or_else(|e| panic!("read {name}: {e}"))
            .trim()
            .to_string()
    };

    assert_eq!(read("memory.max"), limits.memory_max_bytes.to_string());
    assert_eq!(read("memory.swap.max"), "0");
    assert_eq!(read("memory.oom.group"), "1");
    assert_eq!(read("pids.max"), limits.pids_max.to_string());
    assert_eq!(
        read("cpu.max"),
        format!("{} 100000", limits.cpu_quota_us_per_100ms)
    );

    drop(guard);
    assert!(
        !leaf.exists(),
        "Drop should have removed {}",
        leaf.display()
    );
}

#[test]
fn rejects_duplicate_active_run_id_and_allows_reuse_after_drop() {
    let limits = sample_limits();
    let run_id = unique_run_id("dup");

    let first = CgroupGuard::create(&run_id, &limits).expect("create first guard");
    let leaf = first.path().to_path_buf();

    // Creating a second guard with the same active run_id must fail without deleting the first.
    assert!(CgroupGuard::create(&run_id, &limits).is_err());
    assert!(leaf.is_dir());

    drop(first);
    assert!(!leaf.exists());

    // Once dropped, the same run_id can be created again cleanly.
    let second = CgroupGuard::create(&run_id, &limits).expect("recreate after drop");
    assert!(second.path().is_dir());
    drop(second);
    assert!(!leaf.exists());
}

#[test]
fn parses_event_counters() {
    let contents = "low 0\noom 1\noom_kill 2\noom_group_kill 1\n";

    assert!(parse_event_counter(contents, "oom").is_ok_and(|res| res == 1));
    assert!(parse_event_counter(contents, "oom_kill").is_ok_and(|res| res == 2));

    assert!(parse_event_counter(contents, "missing").is_err());
    assert!(parse_event_counter("oom_kill nope\n", "oom_kill").is_err());
}

#[test]
fn drop_kills_running_process() {
    let limits = SandboxLimits {
        memory_max_bytes: 64 * 1024 * 1024,
        pids_max: 10,
        cpu_quota_us_per_100ms: 50_000,
        wall_timeout: Duration::from_secs(5),
    };

    let guard = CgroupGuard::create("drop-kill", &limits).expect("create cgroup guard");

    assert!(guard.add_pid(0).is_err());

    let mut child = std::process::Command::new("sleep")
        .arg("60")
        .spawn()
        .expect("spawn sleep child");
    assert!(guard.add_pid(child.id()).is_ok());

    let leaf = guard.path().to_path_buf();
    drop(guard);

    assert!(!leaf.exists());

    let status = child.wait().expect("wait for killed child");
    assert_eq!(status.signal(), Some(9));
}

#[test]
#[ignore = "helper func"]
fn oom_helper_child() {
    let _ = std::io::Read::read_to_end(&mut std::io::stdin(), &mut Vec::new());

    let buf = vec![1u8; 64 * 1024 * 1024];
    std::hint::black_box(buf);
}

#[test]
fn detects_oom_kill_and_reads_stats() {
    let limits = SandboxLimits {
        memory_max_bytes: 8 * 1024 * 1024,
        pids_max: 10,
        cpu_quota_us_per_100ms: 50_000,
        wall_timeout: Duration::from_secs(5),
    };

    let guard = CgroupGuard::create("oom-kill", &limits).expect("create cgroup guard");

    let mut child = Command::new(std::env::current_exe().expect("locate test binary"))
        .args(["--ignored", "--exact", "sandbox::tests::oom_helper_child"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("spawn oom helper");

    guard.add_pid(child.id()).expect("add child pid to cgroup");
    drop(child.stdin.take());

    let status = child.wait().expect("wait for killed child");
    let stats = guard.read_stats().expect("read stats after oom kill");

    assert_eq!(status.signal(), Some(9));
    assert!(stats.oom_kill > 0);
    assert!(stats.peak_ram > 0);
    assert_eq!(stats.pids_fork_rejected, 0);

    drop(guard);
}

#[test]
#[ignore = "helper func"]
fn pids_helper_child() {
    let _ = std::io::Read::read_to_end(&mut std::io::stdin(), &mut Vec::new());

    let handles: Vec<_> = (0..8)
        .filter_map(|_| {
            std::thread::Builder::new()
                .spawn(|| thread::sleep(Duration::from_millis(200)))
                .ok()
        })
        .collect();

    handles.into_iter().for_each(|h| {
        let _ = h.join();
    });
}

#[test]
fn detects_pids_max_and_reads_stats() {
    let limits = SandboxLimits {
        memory_max_bytes: 64 * 1024 * 1024,
        pids_max: 4,
        cpu_quota_us_per_100ms: 50_000,
        wall_timeout: Duration::from_secs(5),
    };

    let guard = CgroupGuard::create("pids-limit", &limits).expect("create cgroup guard");

    let mut child = Command::new(std::env::current_exe().expect("locate test binary"))
        .args([
            "--ignored",
            "--exact",
            "--test-threads=1",
            "sandbox::tests::pids_helper_child",
        ])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("spawn pids helper");

    guard.add_pid(child.id()).expect("add child pid to cgroup");
    drop(child.stdin.take());

    let status = child.wait().expect("wait for child to exit");
    let stats = guard
        .read_stats()
        .expect("read stats after pids limit reached");

    assert_eq!(status.signal(), None);
    assert_eq!(stats.oom_kill, 0);
    assert!(stats.peak_ram > 0);
    assert!(stats.pids_fork_rejected >= 4);

    drop(guard);
}
