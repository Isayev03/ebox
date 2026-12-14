# EphemeralBox (`ebox`)

**Run untrusted binaries and scripts inside disposable, sub-second QEMU micro-VMs with real-time behavioral telemetry.**

`ebox` spins up an isolated, RAM-backed Alpine Linux micro-VM for a single execution, streams process, filesystem, and network activity directly to your terminal, and destroys the environment upon exit—leaving zero trace on your host machine.

---

## Key Features

- **Hardware-Level Isolation:** Executes payloads inside an independent QEMU micro-VM rather than weak user-space containers.
- **Zero-Persistence RAM Disk:** Runs entirely in volatile memory (`initramfs`). When execution ends, the VM is wiped instantly.
- **Air-Gapped by Default:** Network interfaces are completely disabled (`-nic none`) unless `--net monitor` is explicitly passed.
- **Real-Time Telemetry Stream:** Captures spawned processes (`[PROC]`), dropped/modified files (`[FILE]`), and TCP socket activity (`[NET]`) live over serial console.
- **Zero-Dependency Payload Injection:** Packs target files into an in-memory POSIX TAR block device without external ISO tools.

---

## Quick Start

### 1. Prerequisites
- [Rust toolchain](https://rustup.rs/) (`cargo`)
- [QEMU](https://www.qemu.org/download/) (`qemu-system-x86_64`)

### 2. Build & Initialize
```bash
git clone [https://github.com/Isayev03/ebox.git](https://github.com/Isayev03/ebox.git)
cd ebox
cargo build --release
./target/release/ebox init