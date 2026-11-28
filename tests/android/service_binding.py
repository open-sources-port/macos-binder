#!/usr/bin/env python3
"""Run manifest service discovery and same-package binding in an isolated ART guest."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import time

ROOT = Path(__file__).resolve().parents[2]


def stop(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sysroot", required=True, type=Path)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    sysroot = args.sysroot.resolve()
    if ROOT / "build" not in sysroot.parents:
        parser.error("Use a dedicated rootfs under build/, not a running instance")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if not (sysroot / "system/framework/framework.jar").is_file():
        parser.error("Android framework.jar missing from the test rootfs")
    work = ROOT / "build/android-service-test"
    apk = work / "services.apk"
    if not apk.is_file():
        parser.error("Build tests/assets/android-services/build-apk.sh first")
    # Each run gets its own service endpoint and registry; never reset a user's daemon.
    socket_name = f"svc-{os.getpid()}.sock"
    sock = sysroot / "tmp" / socket_name
    logpath = work / "runtime.log"
    registry = work / "packages.properties"
    registry.write_text("")
    result = {
        "passed": False,
        "last_phase": None,
        "native_crash": False,
        "activity_failed": False,
        "main_looper_failed": False,
        "process_exit_code_before_stop": None,
        "log": str(logpath),
    }
    service = process = None
    os.chdir(ROOT)
    with (work / "service.log").open("w") as service_log:
        try:
            service = subprocess.Popen([
                str(ROOT / "build/bin/muplard"), "--socket", str(sock),
                "--registry", str(registry), "--pid-file", str(work / "service.pid"),
                "--settings", str(work / "settings.db"),
            ], stdout=service_log, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 5
            while not sock.exists() and time.monotonic() < deadline:
                if service.poll() is not None:
                    raise RuntimeError("Private daemon exited; see service.log")
                time.sleep(0.05)
            if not sock.exists():
                raise RuntimeError("Private daemon did not start; see service.log")
            env = dict(os.environ, MUPLAR_SERVICE_SOCKET="/tmp/" + socket_name)
            with logpath.open("w") as log:
                process = subprocess.Popen([
                    str(ROOT / "build/bin/mup"), "--sysroot", str(sysroot),
                    "--apk", str(apk),
                ], env=env, stdout=log, stderr=subprocess.STDOUT)
                deadline = time.monotonic() + args.timeout
                while process.poll() is None and time.monotonic() < deadline:
                    text = logpath.read_text(errors="replace")
                    if any(marker in text for marker in (
                            "SERVICE_BINDING_SMOKE_PASS", "SERVICE_BINDING_SMOKE_FAIL",
                            "failed to invoke onCreate", "main looper exited:",
                            "MUPLAR CRASH HANDLER", "runtime shim load failed")):
                        break
                    time.sleep(0.1)
                text = logpath.read_text(errors="replace")
                phases = [line.split("SERVICE_BINDING_SMOKE_PHASE ", 1)[1]
                          for line in text.splitlines()
                          if "SERVICE_BINDING_SMOKE_PHASE " in line]
                result.update({
                    "last_phase": phases[-1] if phases else None,
                    "native_crash": "MUPLAR CRASH HANDLER" in text,
                    "activity_failed": "failed to invoke onCreate" in text,
                    "main_looper_failed": "main looper exited:" in text,
                    "process_exit_code_before_stop": process.poll(),
                    "binder_transport": "rpc" if "[Muplar/BinderRPC] native socket transport initialized" in text else "kernel-unavailable",
                    "test_failed": "SERVICE_BINDING_SMOKE_FAIL" in text,
                    "runtime_shim_failed": "runtime shim load failed" in text,
                })
                result["passed"] = (
                    "SERVICE_BINDING_SMOKE_PASS" in text
                    and not any(result[name] for name in (
                        "native_crash", "activity_failed", "main_looper_failed",
                        "test_failed", "runtime_shim_failed")))
                if not result["passed"]:
                    result["error"] = "Service discovery/binding smoke failed; see runtime.log"
        except (RuntimeError, OSError) as error:
            result["error"] = str(error)
        finally:
            stop(process)
            stop(service)
    (work / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
