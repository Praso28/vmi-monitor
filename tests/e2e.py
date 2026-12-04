#!/usr/bin/env python3
"""End-to-end tests: run the real vmi-monitor binary on every synthetic scenario.

usage: e2e.py VMI_MONITOR MKSCENARIO
"""
import json
import os
import subprocess
import sys
import tempfile

EXPECTED = {
    "clean": {},
    "syscall-table-hook": {"syscall_table_hook": 2},
    "inline-hook": {"inline_hook": 1, "ftrace_redirect": 1},
    "hidden-process": {"hidden_process": 1},
    "masquerade": {"kthread_impersonation": 1, "comm_mismatch": 1},
    "rootkit": {"syscall_table_hook": 2, "hidden_process": 1},
}
# Exit codes with the default --fail-on medium.
EXIT = {"clean": 0, "masquerade": 1}

failures = 0


def check(cond, msg):
    global failures
    if not cond:
        failures += 1
        print("FAIL:", msg)


def run(*args):
    return subprocess.run(args, capture_output=True, text=True, timeout=60)


def main():
    mon, mk = sys.argv[1], sys.argv[2]
    with tempfile.TemporaryDirectory() as d:
        r = run(mk, "--all", d)
        check(r.returncode == 0, f"mkscenario failed: {r.stderr}")
        for name, want in EXPECTED.items():
            snap, prof = os.path.join(d, name + ".snap"), os.path.join(d, name + ".profile")
            r = run(mon, "--snapshot", snap, "--profile", prof, "--json")
            check(r.returncode == EXIT.get(name, 1), f"{name}: exit {r.returncode}, stderr {r.stderr}")
            try:
                rep = json.loads(r.stdout)
            except json.JSONDecodeError as exc:
                check(False, f"{name}: invalid JSON: {exc}")
                continue
            got = {}
            for f in rep["findings"]:
                got[f["check"]] = got.get(f["check"], 0) + 1
            check(got == want, f"{name}: findings {got}, want {want}")
            check(rep["kaslr_slide"] == "0x1c600000", f"{name}: slide {rep['kaslr_slide']}")
            check(rep["backend"] == "snapshot" and rep["schema"] == 1, f"{name}: metadata")

            t = run(mon, "-s", snap, "-p", prof, "-v")
            check(t.returncode == r.returncode, f"{name}: text and JSON exit codes differ")
            check("PID" in t.stdout, f"{name}: verbose text lacks process table")

        clean_s, clean_p = os.path.join(d, "clean.snap"), os.path.join(d, "clean.profile")
        mas_s, mas_p = os.path.join(d, "masquerade.snap"), os.path.join(d, "masquerade.profile")

        # --fail-on thresholds
        check(run(mon, "-s", mas_s, "-p", mas_p, "--fail-on", "high").returncode == 0, "fail-on high")
        check(run(mon, "-s", mas_s, "-p", mas_p, "--fail-on", "low").returncode == 1, "fail-on low")
        check(run(mon, "-s", mas_s, "-p", mas_p, "--no-exe").returncode == 0, "--no-exe")

        # Baseline round trip
        bl = os.path.join(d, "bl.txt")
        r = run(mon, "-s", clean_s, "-p", clean_p, "--save-baseline", bl)
        check(r.returncode == 0 and os.path.getsize(bl) > 0, f"save-baseline: {r.stderr}")
        check(run(mon, "-s", clean_s, "-p", clean_p, "--baseline", bl).returncode == 0, "baseline clean")

        # Output file
        out = os.path.join(d, "out.json")
        r = run(mon, "-s", clean_s, "-p", clean_p, "--json", "-o", out)
        check(r.returncode == 0 and r.stdout == "", "-o writes file, not stdout")
        with open(out) as f:
            check(json.load(f)["findings"] == [], "-o content")

        # Errors exit 2 with a message, never a stack of garbage output
        bad = [
            ([], "give exactly one"),
            (["-s", clean_s], "--profile is required"),
            (["-s", clean_s, "-p", clean_p, "--kaslr-slide", "0"], "init_task"),
            (["-s", clean_s, "-p", clean_p, "--kaslr-slide", "zz"], "bad --kaslr-slide"),
            (["-s", clean_s, "-p", clean_p, "--fail-on", "urgent"], "bad --fail-on"),
            (["-s", "/nonexistent.snap", "-p", clean_p], "cannot open snapshot"),
            (["-s", clean_s, "-p", "/nonexistent.profile"], "cannot open profile"),
            (["-s", clean_p, "-p", clean_p], "not a vmi-monitor snapshot"),
            (["-s", clean_s, "-p", clean_p, "extra"], "unexpected argument"),
        ]
        for args, msg in bad:
            r = run(mon, *args)
            check(r.returncode == 2 and msg in r.stderr, f"{args}: exit {r.returncode} stderr {r.stderr!r}")

        r = run(mon, "--help")
        check(r.returncode == 0 and "Usage:" in r.stdout, "--help")
        r = run(mon, "--version")
        check(r.returncode == 0 and r.stdout.startswith("vmi-monitor "), "--version")

    print("e2e:", "FAILED" if failures else "ok")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
