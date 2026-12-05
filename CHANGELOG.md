# Changelog

## 1.0.0

Rewrite of the course prototype into a tested tool.

- Removed the simulated process list the prototype printed when it couldn't read the guest, and the name-based "detections" (`malware`, `.exe`, `notepad`) that only matched that simulated list.
- Fixed symbol resolution: symbols now come from the guest's System.map (or a profile), with the KASLR slide derived from the guest's LSTAR, instead of the host's `/boot/System.map-$(uname -r)`.
- New process cross-view (task list vs process tree), inline hook and ftrace redirect detection, syscall baselines, and comm vs executable checks.
- Detection core separated from LibVMI behind a memory-source interface; new offline snapshot backend.
- `tools/btf2profile.py` builds a profile from the guest's BTF; `tools/mkscenario` builds synthetic test snapshots.
- Unit, end-to-end and parser tests; CI with gcc and clang, ASan/UBSan, and a LibVMI build.
- JSON output, `--watch`, `--pause`, `--fail-on` and documented exit codes.
- Demo site deployed to GitHub Pages from CI.
- Removed the malware simulator programs, run scripts, a cloud-init image with a default password, and committed logs and build files.
