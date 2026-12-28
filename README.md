# veriloop

Rootless Linux verification harness in Rust for untrusted code and formal proof rollouts (RLVR and coding-agent evaluation).

See [DESIGN.md](DESIGN.md) for the invariants and build roadmap.

## Status

- **Layer 1A (done):** Rootless cgroups v2 guard (`CgroupGuard`, `CgroupStats`) with portable `/proc/self/cgroup` ancestor discovery, `memory`/`pids`/`cpu` limits, OOM and fork-rejection counters, and RAII `cgroup.kill` teardown.
- **Layer 1B (next):** Unprivileged namespaces (`CLONE_NEWUSER`, `CLONE_NEWPID`, `CLONE_NEWNS`, `CLONE_NEWNET`, `CLONE_NEWIPC`, `CLONE_NEWUTS`), UID/GID maps, and `pivot_root` filesystem jail.

## Running tests

Tests exercise real rootless cgroups v2 on Linux and require a delegated cgroup v2 ancestor with `cpu`, `memory`, and `pids` enabled in `cgroup.subtree_control` (default under `systemd` user sessions).

```bash
cargo test
```

## License

MIT. See [LICENSE](LICENSE).
