# vmi-monitor

[![CI](https://github.com/Praso28/vmi-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/Praso28/vmi-monitor/actions/workflows/ci.yml)
[![Demo site](https://github.com/Praso28/vmi-monitor/actions/workflows/pages.yml/badge.svg)](https://praso28.github.io/vmi-monitor/)

**Agentless rootkit checks for Linux virtual machines, run from the hypervisor.**

vmi-monitor reads a running KVM guest's kernel memory from the host (via [LibVMI](https://github.com/libvmi/libvmi)) and reports signs of kernel tampering. Nothing is installed in the guest, so a compromised guest has nothing to disable or lie to.

**Live demo:** <https://praso28.github.io/vmi-monitor/> shows the real binary's reports on synthetic memory snapshots (a web page can't host a VM).

## What it checks

| Check | Finds | Severity |
|---|---|---|
| `syscall_table_hook` | A `sys_call_table` entry pointing outside core kernel text (`_stext`..`_etext`), as module rootkits do | high |
| `syscall_table_changed` | An entry that differs from a known-good baseline (catches redirection inside text) | high |
| `inline_hook` | A syscall handler whose first instruction jumps out of kernel text (`jmp rel32`, `jmp [rip+x]`, `movabs rax; jmp rax`) | high |
| `ftrace_redirect` | A handler that starts with a `call` out of kernel text. Tracers do this legitimately, and so do ftrace-based rootkits | medium |
| `hidden_process` | A process in its parent's `children` list but unlinked from `init_task.tasks` (DKOM hiding from `ps` and `/proc`) | high |
| `orphan_task` | The reverse: in the task list but in no parent's children list | medium |
| `duplicate_pid` | Two thread-group leaders reporting the same PID | medium |
| `kthread_impersonation` | A user-space process named like a kernel thread (`kworker/…`, `[…]`) | medium |
| `comm_mismatch` | A process name that differs from the executable it runs (interpreters excluded) | low |
| `list_corruption`, `walk_error`, `walk_limit` | Looped, broken or runaway kernel lists | high / medium |

Before any check runs, vmi-monitor confirms that `init_task` is PID 0 named `swapper`. If the profile doesn't match the guest kernel (wrong System.map, offsets or KASLR slide), it stops with an error instead of reporting nonsense.

## Quick start (no VM needed)

```bash
sudo apt install build-essential cmake python3     # Debian/Ubuntu
make test                                          # build, then unit + end-to-end tests
make scenarios                                     # write synthetic snapshots to ./scenarios
./build/vmi-monitor --snapshot scenarios/rootkit.snap --profile scenarios/rootkit.profile -v
```

```
3 finding(s):
  [high  ] hidden_process         Process hidden from the task list
           PID 4242 (sysupdate) is in its parent's children list but not in init_task.tasks, ...
  [high  ] syscall_table_hook     System call table entry points outside kernel text
           kill (nr 62) -> 0xffffffffc0a01480, outside kernel text [...]
  [high  ] syscall_table_hook     System call table entry points outside kernel text
           getdents64 (nr 217) -> 0xffffffffc0a01120, outside kernel text [...]
```

`./build/mkscenario --list` lists the scenarios: `clean`, `syscall-table-hook`, `inline-hook`, `hidden-process`, `masquerade` and `rootkit`. They are synthetic memory layouts built to exercise each check, not captures of real machines or real malware.

## Monitoring a live KVM guest

### 1. Build with LibVMI

Install LibVMI 0.15 or newer with KVM support ([build instructions](https://github.com/libvmi/libvmi#building)). The CI `libvmi` job shows the exact steps on Ubuntu 24.04. Then `make build` detects it automatically. To require it, use `make build CMAKE_FLAGS=-DVMIMON_WITH_LIBVMI=ON`.

LibVMI's KVM driver comes in two forms: the default one built on KVMi (needs `libkvmi` and a KVMi-enabled host kernel from the [KVM-VMI project](https://github.com/KVM-VMI/kvm-vmi)), and a legacy one (`-DENABLE_KVM_LEGACY=ON`) that needs a QEMU patched for memory access. Stock QEMU/KVM supports neither, so check the LibVMI docs for your host.

### 2. Describe the guest kernel

vmi-monitor needs the guest's symbol addresses and structure offsets. Copy two files out of the **guest**, not the host:

```bash
# inside the guest
sudo cp /sys/kernel/btf/vmlinux /tmp/vmlinux.btf
sudo cp /boot/System.map-$(uname -r) /tmp/System.map
```

Then generate a profile on the host:

```bash
tools/btf2profile.py --btf vmlinux.btf --system-map System.map --syscall-count 462 > guest.profile
```

BTF ships with most distribution kernels since about 5.4. `--syscall-count` is the guest's `NR_syscalls` (462 on recent x86_64 kernels; check `arch/x86/entry/syscalls/syscall_64.tbl` for your version). The profile format is plain `key = value`, documented in [`src/core/profile.h`](src/core/profile.h).

### 3. Scan

```bash
sudo ./build/vmi-monitor --domain ubuntu-guest --profile guest.profile --pause -v
```

* `--pause` pauses the guest for each scan so the two process views can't race with forks and exits. Without it, a busy guest can produce transient `orphan_task` or `hidden_process` findings.
* The KASLR slide is derived from the guest's `IA32_LSTAR` MSR (the runtime address of `entry_SYSCALL_64`). If that fails, pass `--kaslr-slide`.
* Take a baseline on a known-good boot with `--save-baseline good.baseline`, then add `--baseline good.baseline` to later scans.
* `--watch 30` rescans every 30 seconds. `--json` prints one JSON object per scan, for a SIEM or `jq`.

Exit status: `0` no findings at or above `--fail-on` (default `medium`), `1` findings, `2` error.

## How it is built

```
src/core/       detection logic; pure C11, reads memory only through memsrc_t
src/backends/   snapshot (offline, used by tests and the demo) and libvmi (live KVM)
src/cli/        vmi-monitor command line
tools/          mkscenario (synthetic snapshots), btf2profile.py, build_site.py
tests/          unit tests (C), end-to-end CLI tests and BTF parser tests (Python)
site/           demo page; CI fills it with real reports and deploys it to GitHub Pages
docs/report/    the original course report and slides
```

The detectors never call LibVMI directly. They read guest memory through a small interface (`memsrc_t`), so the same code runs against a live VM or a snapshot file. That is what makes the checks testable without a hypervisor.

The LibVMI backend uses LibVMI only for paging and raw memory reads. Kernel addresses are translated through the guest's own page tables (vCPU 0's CR3, with the KPTI user/kernel split handled), so no LibVMI OS profile (Rekall or Volatility ISF) is needed.

## Testing

`make test` runs:

* **Unit tests** (`tests/unit/test_core.c`): every check against every scenario, plus corrupted lists, unreadable pointers, walk limits, wrong profiles and wrong KASLR slides, baselines, snapshot file validation and JSON escaping.
* **End-to-end tests** (`tests/e2e.py`): the real binary on every scenario, exit codes, `--fail-on`, baselines and error handling.
* **BTF parser tests** (`tests/test_btf2profile.py`): a hand-built BTF blob, plus a plausibility check against the test machine's own `/sys/kernel/btf/vmlinux` when one exists.

`make sanitize` runs the same tests under AddressSanitizer and UBSan with `-Werror`. CI runs both with gcc and clang, and builds and tests the LibVMI backend against a pinned LibVMI commit.

## Limitations

* **x86_64 Linux guests only.** The instruction decoding, KASLR derivation and syscall numbering assume x86_64.
* **The live backend is compile- and link-tested in CI, not run against a VM there.** CI has no KVM host with VMI support. Every detector is tested through the snapshot backend, which shares all analysis code with live mode.
* On kernels with the 2024 "don't force indirect calls for system calls" change (mainline 6.9 and many stable backports), syscalls dispatch through `x64_sys_call()` rather than `sys_call_table`. A table overwrite is still a strong tampering signal, but rootkits on those kernels tend to hook the handlers instead, which is what the inline and ftrace checks look at.
* A rootkit that unlinks a process from both lists, or hooks deeper than the first instruction, won't be caught by these checks. Full kernel text hashing and module list cross-views are natural next steps.

## Background

This started as a course project on virtual machine introspection. The slides and report are in [`docs/report/`](docs/report/main.pdf). The original prototype printed simulated processes when it couldn't read the guest and resolved kernel symbols from the host's System.map instead of the guest's. Version 1.0 replaced that with the design above.

vmi-monitor is a defensive tool. It only reads guest memory and never writes to it.
