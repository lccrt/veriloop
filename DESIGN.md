# veriloop design

Rootless Linux verification harness in Rust for untrusted code and formal proof rollouts (RLVR and coding-agent evaluation).

## Core invariants

1. **Two-phase separation (DUT vs. testbench):**
   - **Phase 1 (candidate / DUT):** Isolated network namespace (`CLONE_NEWNET`), read-only system mounts, writable scratch `/work`, hidden oracle and tests unmounted.
   - **Phase 2 (oracle / testbench):** `/work` remounted read-only, hidden oracle mounted in, assertions executed against the frozen workspace.
2. **Fail-closed verdict taxonomy:**
   - `Pass { assertions: NonZeroU32 }` (`reward = 1.0`): exit `0`, zero OOM or timeout events, `assertions >= 1`, intact oracle digest.
   - `Fail { reason }` (`reward = 0.0`): candidate failed build or assertions, timed out, hit `memory.max`, or hit `pids.max`.
   - `Unverified { fault }` (`reward = None`): host or sandbox setup failed, the test suite ran `0` assertions, or the task spec is corrupt. Separating `Unverified` from `Fail` stops harness faults from rewarding or penalizing a rollout.
3. **Zero leaked processes or cgroups:**
   - Each run executes inside an ephemeral cgroup v2 leaf (`memory.max`, `memory.swap.max = 0`, `memory.oom.group = 1`, `pids.max`, `cpu.max`).
   - Teardown writes `1` to `cgroup.kill` in `Drop` and retries `rmdir` until `EBUSY` clears or a 500 ms deadline expires.
4. **Fenced, idempotent job queue:**
   - Content-addressed idempotency key: `sha256(task_id || candidate_hash || limits_hash)`.
   - Lease claims increment a monotonic `epoch` fencing token. Result commits require `WHERE job_id = ? AND epoch = ?` so paused workers cannot overwrite newer leases.

## Build layers

- **Layer 1 (`src/sandbox.rs`): Rootless Linux kernel sandbox**
  - **1A (done):** `CgroupGuard` and `CgroupStats` (portable `/proc/self/cgroup` ancestor discovery, PID-prefixed leaves under `veriloop/`, `memory.events` OOM detection, `pids.events` fork-rejection tracking, atomic `cgroup.kill` + `Drop` cleanup).
  - **1B (next):** Unprivileged namespaces (`CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS`), UID/GID maps, minimal `pivot_root` jail, and blocking `mount`/`unshare` so a same-UID child cannot modify its own cgroup limits.
  - **1C:** Wall-clock deadline supervisor and `Termination` / `SandboxOutcome` classification.
- **Layer 2 (`src/verifier.rs`): Two-phase testbench and `Verdict` state machine**
  - Runs Phase 1, freezes `/work` read-only, runs Phase 2 with the hidden oracle, and computes `Verdict` (with optional `#[kani::proof]` invariants).
- **Layer 3 (`src/queue.rs`): SQLite WAL lease and fencing queue**
  - Atomic lease claims, expiry recovery, monotonic `epoch` fencing on commit, ack-after-commit, and dead-letter queue (DLQ).
- **Layer 4 (`src/main.rs`, `tasks/`): CLI, JSONL trajectory sink, and adversarial suite**
  - Built-in tasks: clean pass, wrong patch, fork-bomb / OOM case, and reward-hacking attempt (test tampering and Lean `sorry` smuggling).
