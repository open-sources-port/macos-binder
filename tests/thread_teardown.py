#!/usr/bin/env python3
"""Exercise terminal guest teardown with futex, pipe and running vCPU siblings."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sysroot", required=True, type=Path)
    args = parser.parse_args()
    sysroot = args.sysroot.resolve()
    if ROOT / "build" not in sysroot.parents:
        parser.error("Use a dedicated rootfs under build/")
    compiler = shutil.which("aarch64-linux-gnu-gcc")
    if compiler is None:
        parser.error("Static Linux cross-compiler missing: aarch64-linux-gnu-gcc")
    work = ROOT / "build/thread-teardown-test"
    work.mkdir(parents=True, exist_ok=True)
    binary = work / "threadteardown"
    subprocess.run([str(compiler), "-std=c11", "-D_DEFAULT_SOURCE", "-O2", "-static", "-pthread",
                    "-Wall", "-Wextra", "-Werror",
                    str(ROOT / "tests/assets/elf/threadteardown.c"), "-o", str(binary)], check=True)
    result = {"passed": True, "cases": []}
    for mode, expected in (("exit", 23), ("abort", 134)):
        log = work / (mode + ".log")
        try:
            with log.open("w") as output:
                process = subprocess.run([str(ROOT / "build/bin/mup"), "--sysroot", str(sysroot),
                                          str(binary), mode], stdout=output,
                                         stderr=subprocess.STDOUT, timeout=25, check=False)
            text = log.read_text(errors="replace")
            passed = (process.returncode == expected
                      and "THREAD_TEARDOWN_READY" in text
                      and "[Muplar] exit code: " + str(expected) in text)
            result["cases"].append({"mode": mode, "passed": passed,
                                    "exit_code": process.returncode, "expected": expected,
                                    "deferred": "deferring HVF teardown" in text, "log": str(log)})
        except subprocess.TimeoutExpired:
            passed = False
            result["cases"].append({"mode": mode, "passed": False, "timed_out": True, "log": str(log)})
        result["passed"] &= passed
    (work / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
