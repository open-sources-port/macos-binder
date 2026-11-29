#!/usr/bin/env python3
"""Verify real remote Android service workers, shared leases, callbacks and death.

The runner uses only a private daemon and a dedicated rootfs below build/. It
kills one host worker only after matching its daemon generation and parent PID;
a guest-reported PID is never used to select a host process.
"""
import argparse
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import time

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = "com.muplar.serviceworkersmoke.server"
WORKER_PROCESS = PACKAGE + ":worker"
NULL_PROCESS = PACKAGE + ":nullworker"
BROKEN_PROCESS = PACKAGE + ":brokenworker"
CRASH_PROCESS = PACKAGE + ":crashworker"
START = re.compile(r"\[muplard/ServiceWorker\] started package=(\S+) process=(\S+) "
                   r"pid=(\d+) socket=(\S+) log=(.*?) generation=(\d+)(?:\r?$)")
REAP = re.compile(r"\[muplard/ServiceWorker\] reaped pid=(\d+) status=(-?\d+) generation=(\d+)")
FAILURES = ("SERVICE_WORKERS_SMOKE_FAIL", "MUPLAR CRASH HANDLER",
            "failed to invoke onCreate", "main looper exited:", "runtime shim load failed")


def stop(process, timeout=5):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def read(path):
    return path.read_text(errors="replace") if path.is_file() else ""


def records(service_log):
    result = []
    for line in read(service_log).splitlines():
        match = START.search(line)
        if not match:
            continue
        package, process, pid, socket_name, log, generation = match.groups()
        path = Path(log)
        if not path.is_absolute():
            path = ROOT / path
        result.append({"package": package, "process": process, "pid": int(pid),
                       "socket": socket_name, "log": str(path), "generation": int(generation)})
    return result


def reaped(service_log):
    return {(int(pid), int(generation)): int(status)
            for pid, status, generation in REAP.findall(read(service_log))}


def wait_until(predicate, seconds, message, client=None, client_log=None, daemon=None):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if client_log is not None:
            text = read(client_log)
            if any(marker in text for marker in FAILURES):
                raise RuntimeError("Client guest failed; see " + str(client_log))
        if client is not None and client.poll() is not None:
            raise RuntimeError("Client guest exited before completion; see " + str(client_log))
        if daemon is not None and daemon.poll() is not None:
            raise RuntimeError("Private worker daemon exited")
        value = predicate()
        if value:
            return value
        time.sleep(0.1)
    raise RuntimeError(message)


def marker_instance(log, marker):
    match = re.search(re.escape(marker) + r" instance=(\S+)", read(log))
    return match.group(1) if match else None


def find_instance(service_log, instance):
    matching = [item for item in records(service_log)
                if item["package"] == PACKAGE and item["process"] == WORKER_PROCESS
                and "SERVICE_WORKER_TEST_CREATE instance=" + instance in read(Path(item["log"]))]
    if len(matching) > 1:
        raise RuntimeError("A worker instance appeared in multiple host processes")
    return matching[0] if matching else None


def lifecycle_complete(item, instance=None, null=False):
    text = read(Path(item["log"]))
    if "MUPLAR CRASH HANDLER" in text or "runtime shim load failed" in text:
        raise RuntimeError("Worker crashed; see " + item["log"])
    if null:
        names = ["SERVICE_NULL_WORKER_TEST_" + operation
                 for operation in ("CREATE", "BIND", "UNBIND", "DESTROY")]
    else:
        names = ["SERVICE_WORKER_TEST_" + operation + " instance=" + instance
                 for operation in ("CREATE", "BIND", "UNBIND", "DESTROY")]
    return all(text.count(name) == 1 for name in names)


def owned_parent(pid):
    result = subprocess.run(["/bin/ps", "-o", "ppid=", "-p", str(pid)],
                            check=False, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    value = result.stdout.strip()
    return int(value) if result.returncode == 0 and value.isdigit() else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sysroot", required=True, type=Path)
    parser.add_argument("--timeout", type=int, default=90,
                        help="Maximum wait for each guest/worker phase")
    args = parser.parse_args()
    sysroot = args.sysroot.resolve()
    if ROOT / "build" not in sysroot.parents:
        parser.error("Use a dedicated rootfs under build/, not a running instance")
    if not (sysroot / "system/framework/framework.jar").is_file():
        parser.error("Android framework.jar missing from the selected rootfs")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    work = ROOT / "build/android-service-worker-test"
    apk = work / "workers.apk"
    if not apk.is_file():
        parser.error("Build tests/assets/android-service-workers/build-apk.sh first")
    gate = sysroot / "data/user/0" / PACKAGE / "files/continue-after-clean"
    if not gate.resolve().is_relative_to(sysroot):
        parser.error("Test gate escapes the selected rootfs")
    gate.unlink(missing_ok=True)
    registry = work / "packages.properties"
    registry.write_text("")
    socket_name = f"sw-{os.getpid()}.sock"
    socket_path = sysroot / "tmp" / socket_name
    client_log = work / "client.log"
    service_log = work / "service.log"
    result = {"passed": False, "shared_worker": False, "clean_release": False,
              "remote_callback": False, "death_observed": False, "replacement": False,
              "null_binding": False, "startup_failure_rejected": False, "lifecycle_failure_rejected": False, "worker_cleanup": False, "workers": [],
              "client_log": str(client_log), "service_log": str(service_log)}
    daemon = client = None
    os.chdir(ROOT)
    try:
        with service_log.open("w") as daemon_output, client_log.open("w") as client_output:
            daemon = subprocess.Popen([
                str(ROOT / "build/bin/muplard"), "--socket", str(socket_path),
                "--registry", str(registry), "--pid-file", str(work / "service.pid"),
                "--settings", str(work / "settings.db"),
                "--service-worker-sysroot", str(sysroot),
                "--service-worker-runner", str(ROOT / "build/bin/mup"),
            ], stdout=daemon_output, stderr=subprocess.STDOUT)
            wait_until(socket_path.exists, 5, "Private daemon did not start", daemon=daemon)
            env = dict(os.environ, MUPLAR_SERVICE_SOCKET="/tmp/" + socket_name)
            client = subprocess.Popen([
                str(ROOT / "build/bin/mup"), "--sysroot", str(sysroot), "--apk", str(apk),
            ], env=env, stdout=client_output, stderr=subprocess.STDOUT)
            waits = {"client": client, "client_log": client_log, "daemon": daemon}
            initial_instance = wait_until(
                lambda: marker_instance(client_log, "WORKER_CLEAN_RELEASED"), args.timeout,
                "Initial worker clients did not complete", **waits)
            initial = wait_until(lambda: find_instance(service_log, initial_instance), 5,
                                 "Initial worker host identity missing", **waits)
            wait_until(lambda: lifecycle_complete(initial, initial_instance)
                       and (initial["pid"], initial["generation"]) in reaped(service_log),
                       args.timeout, "Last-client release did not destroy/reap initial worker", **waits)
            launches = records(service_log)
            if len(launches) != 1 or initial["package"] != PACKAGE:
                raise RuntimeError("Two connections did not share exactly one host worker")
            result.update(shared_worker=True, clean_release=True)
            gate.parent.mkdir(parents=True, exist_ok=True)
            gate.write_text("clean worker lifecycle and host reap verified\n")
            killed_instance = wait_until(
                lambda: marker_instance(client_log, "WORKER_READY_FOR_KILL"), args.timeout,
                "Death-test worker did not become ready", **waits)
            killed = wait_until(lambda: find_instance(service_log, killed_instance), 5,
                                "Death-test worker host identity missing", **waits)
            if killed["pid"] <= 1 or killed["pid"] in (os.getpid(), daemon.pid, client.pid, initial["pid"]):
                raise RuntimeError("Death-test worker host PID is not a fresh owned child")
            if (killed["pid"], killed["generation"]) in reaped(service_log):
                raise RuntimeError("Death-test worker exited before the intended kill")
            if owned_parent(killed["pid"]) != daemon.pid:
                raise RuntimeError("Refusing to kill worker whose parent is not this private daemon")
            os.kill(killed["pid"], signal.SIGKILL)
            result["killed_host_pid"] = killed["pid"]
            wait_until(lambda: "WORKER_DEATH_OBSERVED" in read(client_log), args.timeout,
                       "Client did not observe worker death", **waits)
            wait_until(lambda: (killed["pid"], killed["generation"]) in reaped(service_log),
                       args.timeout, "Killed worker was not reaped", **waits)
            status = reaped(service_log)[(killed["pid"], killed["generation"])]
            if not os.WIFSIGNALED(status) or os.WTERMSIG(status) != signal.SIGKILL:
                raise RuntimeError("Death-test worker did not exit from the intended host SIGKILL")
            result["death_observed"] = True
            replacement_instance = wait_until(
                lambda: marker_instance(client_log, "WORKER_REBOUND"), args.timeout,
                "Dead worker did not rebind to a replacement", **waits)
            replacement = wait_until(lambda: find_instance(service_log, replacement_instance), 5,
                                     "Replacement host identity missing", **waits)
            if replacement["pid"] in (initial["pid"], killed["pid"]) or replacement_instance in (initial_instance, killed_instance):
                raise RuntimeError("Rebinding did not create a distinct host worker/service instance")
            result["replacement"] = True
            wait_until(lambda: "WORKER_NULL_RELEASED" in read(client_log), args.timeout,
                       "Client did not complete remote null-binding checks", **waits)
            failure_started = {}
            failure_seconds = {}
            def failed_workers_complete():
                text = read(client_log)
                now = time.monotonic()
                for kind, process_name in (("BROKEN", BROKEN_PROCESS), ("CRASH", CRASH_PROCESS)):
                    if "WORKER_" + kind + "_REQUESTED" not in text:
                        continue
                    failure_started.setdefault(kind, now)
                    matches = [item for item in records(service_log)
                               if item["package"] == PACKAGE and item["process"] == process_name]
                    finished = ("WORKER_" + kind + "_FAILED" in text and len(matches) == 1
                                and (matches[0]["pid"], matches[0]["generation"]) in reaped(service_log))
                    if finished:
                        failure_seconds.setdefault(kind.lower(), round(now - failure_started[kind], 3))
                    elif now - failure_started[kind] >= 15:
                        raise RuntimeError(kind.lower() + " worker failure did not notify and reap within 15 seconds")
                return len(failure_seconds) == 2 and "SERVICE_WORKERS_SMOKE_PASS" in text
            wait_until(failed_workers_complete, 40,
                       "Worker startup/lifecycle failure phases did not complete", **waits)
            result["failure_seconds"] = failure_seconds
            nulls = wait_until(lambda: [item for item in records(service_log)
                                       if item["package"] == PACKAGE and item["process"] == NULL_PROCESS],
                               5, "Null-binding host worker identity missing", **waits)
            if len(nulls) != 1:
                raise RuntimeError("Null binding used multiple host workers")
            null_worker = nulls[0]
            wait_until(lambda: lifecycle_complete(replacement, replacement_instance)
                       and lifecycle_complete(null_worker, null=True)
                       and all((item["pid"], item["generation"]) in reaped(service_log)
                               for item in records(service_log)),
                       args.timeout, "Final worker release did not destroy and reap all workers", **waits)
            launches = records(service_log)
            broken = [item for item in launches if item["package"] == PACKAGE and item["process"] == BROKEN_PROCESS]
            if len(broken) != 1:
                raise RuntimeError("Application startup failure did not use exactly one broken worker generation")
            broken_worker = broken[0]
            broken_log = read(Path(broken_worker["log"]))
            if ("SERVICE_BROKEN_WORKER_APP_THROW" not in broken_log
                    or "[Muplar/Worker] startup failed" not in broken_log
                    or "SERVICE_BROKEN_WORKER_TEST_CREATE" in broken_log):
                raise RuntimeError("Worker Application failure was swallowed or service creation continued; see " + broken_worker["log"])
            broken_status = reaped(service_log)[(broken_worker["pid"], broken_worker["generation"])]
            if not os.WIFEXITED(broken_status) or os.WEXITSTATUS(broken_status) == 0:
                raise RuntimeError("Broken worker did not exit normally with a nonzero startup-failure status")
            crashes = [item for item in launches if item["package"] == PACKAGE and item["process"] == CRASH_PROCESS]
            if len(crashes) != 1:
                raise RuntimeError("Service.onCreate failure did not use exactly one worker generation")
            crashed_worker = crashes[0]
            crash_log = read(Path(crashed_worker["log"]))
            if ("SERVICE_CRASH_WORKER_TEST_CREATE_STARTED" not in crash_log
                    or "[Muplar/Worker] startup failed" not in crash_log
                    or "SERVICE_CRASH_WORKER_TEST_BIND" in crash_log
                    or re.search(r"\[Muplar/Service\] created component=[^\r\n]*CrashWorkerService", crash_log)):
                raise RuntimeError("Service.onCreate failure was swallowed or binding continued; see " + crashed_worker["log"])
            crash_status = reaped(service_log)[(crashed_worker["pid"], crashed_worker["generation"])]
            if not os.WIFEXITED(crash_status) or os.WEXITSTATUS(crash_status) == 0:
                raise RuntimeError("Crashing service worker did not exit normally with a nonzero failure status")
            if len(launches) != 6 or len({item["generation"] for item in launches}) != 6:
                raise RuntimeError("Unexpected service worker process generations")
            result.update(passed=True, remote_callback=True, null_binding=True,
                          startup_failure_rejected=True, lifecycle_failure_rejected=True,
                          worker_cleanup=True)
    except (RuntimeError, OSError) as error:
        result["error"] = str(error)
    finally:
        result["workers"] = records(service_log)
        stop(client)
        stop(daemon, timeout=10)
        gate.unlink(missing_ok=True)
    text = read(client_log)
    phases = re.findall(r"SERVICE_WORKERS_SMOKE_PHASE ([^\r\n]+)", text)
    result["last_phase"] = phases[-1] if phases else None
    result["native_crash"] = "MUPLAR CRASH HANDLER" in text
    result["activity_failed"] = "failed to invoke onCreate" in text
    if any(marker in text for marker in FAILURES):
        result["passed"] = False
    (work / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
