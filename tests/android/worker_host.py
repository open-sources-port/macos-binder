#!/usr/bin/env python3
"""Test daemon worker leases with a fake host runner; never launch an ART guest."""
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
HEADER = struct.Struct("<IHHI4xQ")


class Client:
    def __init__(self, path):
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.settimeout(3)
        self.socket.connect(str(path))
        self.request_id = 0

    def exact(self, size):
        data = b""
        while len(data) < size:
            part = self.socket.recv(size - len(data))
            if not part:
                raise RuntimeError("daemon disconnected")
            data += part
        return data

    def request(self, opcode, payload=""):
        self.request_id += 1
        data = payload.encode()
        self.socket.sendall(HEADER.pack(0x4D555044, 1, opcode, len(data), self.request_id) + data)
        magic, version, reply_opcode, size, request_id = HEADER.unpack(self.exact(HEADER.size))
        assert (magic, version, reply_opcode, request_id) == (0x4D555044, 1, opcode | 0x8000, self.request_id)
        return self.exact(size).decode()

    def close(self):
        self.socket.close()


def wait_for(predicate, seconds=4):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError("Timed out waiting for worker lifecycle")


def gone(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    return False


def acquire(client, package, process, path="/app.apk"):
    reply = client.request(35, package + "\n" + process + "\n" + path).splitlines()
    assert len(reply) == 5 and reply[0] == "ok", reply
    return {"lease": reply[1], "socket": reply[2], "pid": int(reply[3]), "log": Path(reply[4])}


def main():
    (ROOT / "build").mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="wh-", dir=ROOT / "build"))
    root = work / "r"
    (root / "tmp").mkdir(parents=True)
    (root / "app.apk").write_bytes(b"test APK path; fake host runner never parses it")
    outside = work / "outside.apk"
    outside.write_bytes(b"outside root")
    (root / "escape.apk").symlink_to(outside)
    runner = work / "runner.py"
    runner.write_text("""#!/usr/bin/env python3
import json, os, signal, sys, time
name = os.environ['MUPLAR_SERVICE_WORKER_PROCESS']
print(json.dumps({'argv':sys.argv[1:], 'package':os.environ['MUPLAR_SERVICE_WORKER_PACKAGE'], 'process':name, 'socket':os.environ['MUPLAR_SERVICE_WORKER_SOCKET'], 'daemon':os.environ['MUPLAR_SERVICE_SOCKET']}), flush=True)
if name.endswith(':dead'): sys.exit(3)
if name.endswith(':stubborn'): signal.signal(signal.SIGTERM, signal.SIG_IGN)
while True: time.sleep(.1)
""")
    runner.chmod(0o755)
    registry = work / "packages.properties"
    package = "com.muplar.workerhost"
    registry.write_text("package=" + package + "\napk=/app.apk\n---\n")
    path = root / "tmp/d.sock"
    log_path = work / "daemon.log"
    clients = []
    daemon = None
    owned_pids = set()
    with log_path.open("w") as log:
        daemon = subprocess.Popen([
            str(ROOT / "build/bin/muplard"), "--socket", str(path), "--registry", str(registry),
            "--service-worker-sysroot", str(root), "--service-worker-runner", str(runner),
        ], stdout=log, stderr=subprocess.STDOUT)
        try:
            wait_for(path.exists)
            first = Client(path); clients.append(first)
            second = Client(path); clients.append(second)
            assert first.request(34) == "enabled"
            assert first.request(35, "bad\nprocess\n../escape.apk").startswith("error\n")
            assert first.request(35, package + "\n../bad\n/app.apk").startswith("error\n")
            assert first.request(35, package + "\n" + package + "\n/../app.apk").startswith("error\n")
            assert first.request(35, "com.muplar.unregistered\ncom.muplar.unregistered\n/app.apk").startswith("error\n")
            one = acquire(first, package, package + ":worker", "/missing.apk")
            owned_pids.add(one["pid"])
            two = acquire(second, package, package + ":worker")
            assert one["pid"] == two["pid"] and one["socket"] == two["socket"] and one["lease"] != two["lease"]
            assert first.request(34, one["lease"]) == "alive"
            assert second.request(34, one["lease"]).startswith("error\n")
            assert second.request(36, one["lease"]).startswith("error\n")
            wait_for(lambda: one["log"].is_file() and one["log"].stat().st_size > 0)
            environment = json.loads(one["log"].read_text().splitlines()[0])
            assert environment["package"] == package and environment["process"] == package + ":worker"
            assert environment["socket"] == one["socket"] and environment["daemon"] == "/tmp/d.sock"
            assert environment["argv"] == ["--sysroot", str(root.resolve()), "--apk", str((root / "app.apk").resolve())]
            assert first.request(36, one["lease"]) == "ok"
            assert second.request(34, two["lease"]) == "alive"
            second.close(); clients.remove(second)
            wait_for(lambda: gone(one["pid"]))
            replacement = acquire(first, package, package + ":worker")
            owned_pids.add(replacement["pid"])
            assert replacement["socket"] != one["socket"]
            assert first.request(36, replacement["lease"]) == "ok"
            wait_for(lambda: gone(replacement["pid"]))
            # A crashed generation keeps its stale lease, while a later acquire respawns.
            dead = acquire(first, package, package + ":dead"); owned_pids.add(dead["pid"])
            wait_for(lambda: first.request(34, dead["lease"]) == "dead")
            newer = acquire(first, package, package + ":dead"); owned_pids.add(newer["pid"])
            assert newer["socket"] != dead["socket"]
            assert first.request(34, dead["lease"]) == "dead"
            assert first.request(36, dead["lease"]) == "ok"
            assert first.request(36, newer["lease"]) == "ok"
            # A self-package APK requires an AppSession from this actual peer PID.
            self_package = "com.muplar.selfhost"
            assert first.request(9, self_package + "\n.Main") == "1"
            assert first.request(35, self_package + "\n" + self_package + "\n/escape.apk").startswith("error\n")
            own = acquire(first, self_package, self_package + ":worker"); owned_pids.add(own["pid"])
            assert first.request(36, own["lease"]) == "ok"
            wait_for(lambda: gone(own["pid"]))
            # Shutdown escalates a TERM-ignoring owned child and reaps it.
            stubborn = acquire(first, package, package + ":stubborn"); owned_pids.add(stubborn["pid"])
            wait_for(lambda: stubborn["log"].is_file() and stubborn["log"].stat().st_size > 0)
            daemon.terminate()
            assert daemon.wait(timeout=5) == 0
            wait_for(lambda: gone(stubborn["pid"]))
            assert all(gone(pid) for pid in owned_pids)
        finally:
            for client in clients:
                client.close()
            if daemon.poll() is None:
                daemon.terminate()
                try: daemon.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    daemon.kill(); daemon.wait()
    result = {"passed": True, "log": str(log_path), "purpose": "host-only fake runner; no guests"}
    (work / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
