# veriloop — Architecture & Build Roadmap

Minimal, rootless Linux verification harness for untrusted code & formal proof rollouts (RLVR / agent evaluation).

## Core Invariants

1. **Two-phase anti-cheat separation (DUT vs. Testbench):**
   - **Phase 1 (Candidate / DUT):** Network dead (`CLONE_NEWNET`), read-only system mounts, writable scratch `/work`, hidden oracle/tests **unmounted** (not present anywhere in the mount namespace).
   - **Phase 2 (Oracle / Testbench):** Candidate `/work` remounted **read-only**, hidden oracle mounted in, deterministic assertions executed.
2. **Fail-closed verdict taxonomy:**
   - `Pass { assertions: NonZeroU32 }` (`reward = 1.0`) — exit `0`, zero OOM/timeout events, `assertions >= 1`, oracle digest intact.
   - `Fail { reason }` (`reward = 0.0`) — candidate failed build/assertions, timed out, OOM-killed, or hit PID cap.
   - `Unverified { fault }` (`reward = None`) — host/sandbox setup failure, empty test suite (`0` assertions), or corrupt task spec. Never punish or reward a rollout when the testbench itself failed to measure cleanly.
3. **Zero orphan processes or leaked kernel objects:**
   - Every run executes inside an ephemeral delegated cgroup v2 leaf (`memory.max`, `memory.swap.max = 0`, `memory.oom.group = 1`, `pids.max`, `cpu.max`).
   - Teardown writes `1` to `cgroup.kill` via RAII (`Drop`) before removing the cgroup directory.
4. **Fenced, idempotent job queue:**
   - Content-addressed idempotency key `sha256(task_id || candidate_hash || limits_hash)`.
   - Lease claims increment a monotonic `epoch` (fencing token). Result commits require `WHERE job_id = ? AND epoch = ?` so zombie workers fail closed.

---

## Build Layers

- **Layer 1 (`src/sandbox.rs`) — Rootless Linux Kernel Sandbox**
  - **1A:** `CgroupGuard` (rootless cgroups v2 under `user@<uid>.service`, `memory.events` OOM detection, atomic `cgroup.kill` + `Drop` cleanup).
  - **1B:** Unprivileged namespaces (`CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS`), UID/GID map, minimal `pivot_root` filesystem jail.
  - **1C:** Wall-clock deadline supervisor & deterministic `Termination` classification.
- **Layer 2 (`src/verifier.rs`) — Two-Phase Testbench & Fail-Closed `Verdict`**
  - Phase 1 (candidate) -> freeze `/work` read-only -> Phase 2 (hidden oracle) -> `Verdict` state machine (+ optional `#[kani::proof]` invariants).
- **Layer 3 (`src/queue.rs`) — SQLite WAL Lease & Fencing Queue**
  - Atomic claim, lease expiry recovery, monotonic `epoch` fencing check on commit, ack-after-commit, and Dead-Letter Queue (DLQ).
- **Layer 4 (`src/main.rs` + `tasks/`) — CLI, JSONL Trajectory Sink & Adversarial Suite**
  - Built-in tasks: clean pass, wrong patch, fork-bomb/OOM, and reward-hacking attempt (test tampering / Lean `sorry` smuggling).
