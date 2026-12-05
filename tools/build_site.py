#!/usr/bin/env python3
"""Build the static demo site: run vmi-monitor on every synthetic scenario.

usage: build_site.py VMI_MONITOR MKSCENARIO SITE_SRC OUT_DIR

Every report on the site is the unedited output of the real binary.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone


def main(argv):
    if len(argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    # Absolute paths: the binaries are run from a temporary directory.
    mon, mk = os.path.abspath(argv[0]), os.path.abspath(argv[1])
    src, out = argv[2], argv[3]
    if os.path.exists(out):
        shutil.rmtree(out)
    shutil.copytree(src, out)
    reports = os.path.join(out, "reports")
    os.makedirs(reports)

    listing = subprocess.run([mk, "--list"], check=True, capture_output=True, text=True).stdout
    scenarios = []
    with tempfile.TemporaryDirectory() as d:
        subprocess.run([mk, "--all", d], check=True)
        for line in listing.splitlines():
            name, _, desc = line.partition(" ")
            snap, prof = os.path.join(d, name + ".snap"), os.path.join(d, name + ".profile")
            args = ["--snapshot", f"{name}.snap", "--profile", f"{name}.profile"]
            r = subprocess.run([mon] + args + ["--json"], capture_output=True, text=True, cwd=d)
            if r.returncode not in (0, 1):
                print(f"{name}: vmi-monitor failed: {r.stderr}", file=sys.stderr)
                return 1
            json.loads(r.stdout)  # must be valid
            with open(os.path.join(reports, name + ".json"), "w") as f:
                f.write(r.stdout)
            t = subprocess.run([mon] + args + ["--verbose"], capture_output=True, text=True, cwd=d)
            with open(os.path.join(reports, name + ".txt"), "w") as f:
                f.write(t.stdout)
            shutil.copy(snap, reports)
            shutil.copy(prof, reports)
            scenarios.append({
                "name": name,
                "description": desc.strip(),
                "exit_code": r.returncode,
                "command": "vmi-monitor " + " ".join(args),
            })

    repo = os.environ.get("GITHUB_REPOSITORY", "")
    sha = os.environ.get("GITHUB_SHA", "")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    meta = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "commit": sha,
        "commit_url": f"https://github.com/{repo}/commit/{sha}" if repo and sha else "",
        "run_url": f"https://github.com/{repo}/actions/runs/{run_id}" if repo and run_id else "",
        "scenarios": scenarios,
    }
    with open(os.path.join(reports, "index.json"), "w") as f:
        json.dump(meta, f, indent=2)
    print(f"built {len(scenarios)} scenario reports into {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
